//! Rust 透明 TCP + TLS MITM（HTTP/1.1 + HTTP/2）原型。
//!
//! 设计目标：
//! - 监听 tproxy 端口，`LocalAddr` 即原始目的地址；
//! - 用现有 CA（`/etc/netsanitizer/certs/ca.crt` + `ca.key`）按 SNI 动态签发叶证书；
//! - TLS 终止后用 hyper 同时处理 H1/H2；
//! - 请求按 `RuleSet` 匹配，命中就返回 403，否则按原始目的 IP 转发到上游；
//! - 明文 80 端口走同一套 HTTP 代理，不做 TLS。
//!
//! 本文件是阶段 #71/#73 的可运行原型：H1/H2 MSTIM + H3/QUIC，不包含 Go 的 DOM/CSS 重写与 ECH/uTLS。

use netsanitizer_engine::assistant;
use base64::Engine as _;
use netsanitizer_engine::latent;
use netsanitizer_engine::pageguard;
use netsanitizer_engine::upstream;

mod dfi_block;
mod domguard;

// $jsonprune 原生剪枝开关（uci: rust_jsonprune，环境变量 NETSANITIZER_RUST_JSONPRUNE）。
// 运行时可用 `set_json_prune_enabled` 关闭，回退到 Go 响应动作路径。
static JSON_PRUNE_ON: AtomicBool = AtomicBool::new(true);

/// DNS-only 表（spyware/反追踪）加载到的域名条数，供状态页展示。
/// 用静态量而不是塞进 State：DNS 服务在 State 之后才构建，静态量最省改动。
static DNS_ONLY_DOMAINS: AtomicU64 = AtomicU64::new(0);
static DNS_ONLY_ALLOW: AtomicU64 = AtomicU64::new(0);
/// DNS 安全观察实例（状态构建时读它的 status_json）。
static DNS_SECURITY: std::sync::OnceLock<Arc<netsanitizer_engine::dns_security::Monitor>> =
    std::sync::OnceLock::new();
/// EDNS MAC 剥离计数（dnsmasq add-mac 的隐私修复指标）。
static EDNS_MAC_STRIPPED: std::sync::OnceLock<Arc<AtomicU64>> = std::sync::OnceLock::new();
/// CNAME 共享表：host → CNAME 尾目标，HTTP 层参与别名匹配。
static CNAME_ALIASES: std::sync::OnceLock<Arc<std::sync::RwLock<HashMap<String, String>>>> =
    std::sync::OnceLock::new();
/// guard 进程 `enforced_applied` 的基线，用于把它的常驻累计折算成本次启动增量。
static GUARD_BASE: std::sync::Mutex<Option<u64>> = std::sync::Mutex::new(None);

pub fn set_json_prune_enabled(on: bool) {
    JSON_PRUNE_ON.store(on, Ordering::Relaxed);
}
mod edge_config;
mod edge_dns;
mod edge_status;

use bytes::{Buf, Bytes};
use http_body::{Body, Frame};
use http_body_util::{combinators::BoxBody, BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::{self, HeaderName, HeaderValue};
use hyper::service::service_fn;
use hyper::{HeaderMap, Method, Request, Response, StatusCode, Uri};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoBuilder;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{RootCertStore, ServerConfig};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{HashMap, VecDeque};
use std::borrow::Cow;
use std::convert::Infallible;
use std::io::{Cursor, IoSlice};
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsRawFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use quinn::{Endpoint as QuicEndpoint, EndpointConfig, TokioRuntime};
use regex::Regex;
use tokio::io::{copy_bidirectional, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio::time::timeout;

/// 上游 TLS 握手超时。劣化链路（丢包/半开）会“TCP 通、握手不回”，
/// 无超时会让客户端干等到自己超时（实测 AAAA-only 站点 20s 无响应）。
const UPSTREAM_TLS_TIMEOUT: Duration = Duration::from_secs(10);

type BoxError = Box<dyn std::error::Error + Send + Sync>;
type ProxyBody = BoxBody<Bytes, BoxError>;

struct EdgeArgs {
    config: String,
    listen: String,
    rules_dir: String,
    ca_dir: String,
    status_path: String,
    /// 多进程实例的聚合状态输出路径：由实例 0 写，内容是把各实例的累计计数
    /// 相加后的合并结果，供 rpcd/LuCI 直接读取（页面不需要知道有几份文件）。
    status_aggregate: Option<String>,
    upstream: Option<String>,
    /// 代理故障时是否回退直连（uci upstream_fallback，默认开）。
    upstream_fallback: bool,
    h3_listen: String,
    dns_listen: String,
    dns_upstream: String,
    dns_mode: String,
    dns_map: Option<String>,
    /// 只在 DNS 层生效的拦截表目录（spyware/反追踪），与 Go `dns_only_dir` 同源。
    dns_only: String,
    /// 是否封锁内置 DoH 端点（与 Go `SetDoHBlock(true, ...)` 同口径）。
    doh_block: bool,
    /// DNS 安全观察（DGA/隧道/NXDOMAIN 洪泛/rebinding）。默认开启但只 shadow。
    dns_security: bool,
    dns_security_mode: String,
    /// CNAME 共享表落盘目录：每实例写 `<dir>/cname-<i>.json`，HTTP 层汇总读取。
    dns_cname_dir: String,
    dfi_block: String,
    engine_socket: Option<String>,
    go_action_socket: Option<String>,
    /// Go 边缘状态文档路径（只读它的实时 total_urls/block，用于统计口径）。
    go_status_path: String,
    go_fallback: Option<String>,
    go_decrypt: String,
    go_block_3p: bool,
    /// 上游 H3 建连超时（毫秒）。超过就判该 host 没有可用 H3，回退 h2 并做负缓存。
    h3_upstream_timeout_ms: u64,
    hls_filter: bool,
    hls_skip_live: bool,
    passthrough: String,
    /// 证书固定学习表（与 Go policy 同一文件，格式 `exp\thost`）。
    learn: String,
    /// (客户端, 主机) 证书固定预判表：第一次 MITM 被客户端拒证书后记住，
    /// 之后同客户端再连同主机直接直通，不再白做一次注定失败的握手。
    cert_reject: String,
    /// 广告承载域目录：命中不做长期学习直通（与 Go `ad_hold_dir` 同口径）。
    ad_hold: String,
    /// SNI 前置阻断表（guard 用同一份文件，边缘只用它来避免把广告域学成直通）。
    sni_block_file: String,
    /// 页面端反拦截（pageguard）：与 Go `anti_adblock/anti_mode/behavior_guard` 同口径。
    pg_anti: bool,
    pg_behavior: bool,
    pg_anti_mode: String,
    pg_behavior_mode: String,
    pg_auto: bool,
    pg_score: i32,
    pg_window: i32,
    /// 页面事件 JSONL（供 autofr / 离线分析用），与 Go 的 page_event_log 同路径。
    page_log: String,
    /// 爱奇艺前贴跳过脚本（Go `iqiyi_ad_skip`，默认开）。
    iqiyi_skip: bool,
    /// 页面端规则选择助手（Go `assistant`）：悬浮按钮 + 拾取器 + 写规则。
    assistant: bool,
    assistant_token: String,
    assistant_hotkey: String,
    assistant_rules: String,
    /// 潜在特征模型（与 Go latent 共用同一 JSON，影子打分）。
    latent: bool,
    latent_mode: String,
    latent_threshold: f64,
    latent_model: String,
    /// TCP 同端口 SO_REUSEPORT 分片数。单进程多 listener，内核按 4-tuple 哈希
    /// 分流，等价于“多实例接收面”，但共享规则集/计数器/证书缓存。
    shards: usize,
    /// H3（QUIC）UDP socket 分片数：QUIC 握手（含叶证书签发）是 CPU 热点，
    /// 多 endpoint 才能让握手分布在多个 worker 上。
    h3_shards: usize,
    /// 多进程场景下的实例号/总数，仅用于状态展示（本轮不启用多进程）。
    instance: i64,
    instances: i64,
    /// HTML 语义净化（块级特征判定）：mode + 阈值。
    semhtml: netsanitizer_engine::semhtml::Cfg,
}

impl EdgeArgs {
    fn parse(raw: &[String]) -> Result<Self, String> {
        let config = arg(raw, "--config").unwrap_or_else(|| "/etc/config/netsanitizer".to_string());
        let cfg = edge_config::Config::load(&config).unwrap_or_default();
        Ok(Self {
            config,
            listen: arg(raw, "--listen").unwrap_or_else(|| cfg.listen()),
            rules_dir: arg(raw, "--rules").unwrap_or_else(|| "/etc/netsanitizer/rules.d".to_string()),
            ca_dir: arg(raw, "--ca-dir").unwrap_or_else(|| cfg.ca_dir()),
            status_path: arg(raw, "--status").unwrap_or_else(|| cfg.status_path()),
            status_aggregate: arg(raw, "--status-aggregate").or_else(|| {
                let v = cfg.get("status_aggregate", "");
                if v.trim().is_empty() { None } else { Some(v) }
            }),
            upstream: arg(raw, "--upstream"),
            upstream_fallback: std::env::var("NETSANITIZER_UPSTREAM_FALLBACK")
                .ok()
                .map(|v| v.trim() != "0")
                .unwrap_or_else(|| cfg.get_bool("upstream_fallback", true)),
            h3_listen: arg(raw, "--h3-listen")
                .unwrap_or_else(|| format!("0.0.0.0:{}", cfg.quic_port())),
            // H3 上游只走源站直连：UDP 穿不过 http:// CONNECT 代理，Go 端同口径。
            // 旧的 `--h3-upstream` 特殊中转在 2026-12-26 一并删除（配置里从未使用，
            // 留着会让 h3_forward/h2_fallback 走两套地址解析口径）。
            dns_listen: arg(raw, "--dns-listen").unwrap_or_else(|| cfg.dns_listen()),
            dns_upstream: arg(raw, "--dns-upstream")
                .unwrap_or_else(|| cfg.get("dns_upstream", "223.5.5.5,119.29.29.29,1.1.1.1#53,8.8.8.8")),
            dns_mode: arg(raw, "--dns-mode").unwrap_or_else(|| cfg.dns_mode()),
            // Rust 主边缘需要导出 host->IP，DFI 才能做流标签对齐。真正的单写者
            // 由 edge_dns 的 active-edge 检查保证：Go 接管时 Rust 不再写。
            dns_map: arg(raw, "--dns-map")
                .or_else(|| {
                    let p = cfg.get("dns_map", "/tmp/netsanitizer-dns-map.json");
                    if p.trim().is_empty() {
                        Some("/tmp/netsanitizer-dns-map.json".to_string())
                    } else {
                        Some(p)
                    }
                }),
            dfi_block: arg(raw, "--dfi-block")
                .unwrap_or_else(|| cfg.get("dfi_block", "/tmp/netsanitizer-dfi/block.json")),
            // DNS-only 表与 Go 共用同一个目录，避免双架构各读一份导致漏过滤。
            dns_only: arg(raw, "--dns-only")
                .unwrap_or_else(|| cfg.get("dns_only_dir", "/etc/netsanitizer/dns-only")),
            doh_block: std::env::var("NETSANITIZER_DOH_BLOCK")
                .ok()
                .map(|v| v.trim() != "0")
                .unwrap_or_else(|| cfg.get_bool("doh_block", true)),
            dns_security: std::env::var("NETSANITIZER_DNS_SECURITY")
                .ok()
                .map(|v| v.trim() != "0")
                .unwrap_or_else(|| cfg.get_bool("dns_security", true)),
            dns_security_mode: arg(raw, "--dns-security-mode")
                .unwrap_or_else(|| cfg.get("dns_security_mode", "shadow")),
            dns_cname_dir: arg(raw, "--dns-cname-dir")
                .unwrap_or_else(|| cfg.get("dns_cname_dir", "/tmp/netsanitizer-cname")),
            engine_socket: arg(raw, "--engine-socket"),
            go_action_socket: arg(raw, "--go-action-socket").or_else(|| {
                let p = cfg.get("go_action_socket", "");
                if p.trim().is_empty() { None } else { Some(p) }
            }),
            // Go 边缘状态文档路径：只用来读它的实时 total_urls/block，
            // 让概览的内容层拦截在 fd 委派场景下也能算全。
            go_status_path: arg(raw, "--go-status")
                .unwrap_or_else(|| cfg.get("go_status_path", "/tmp/netsanitizer-18080.status")),
            // Rust 解不了的连接（无 SNI/ECH/仅 RSA/证书固定/上游代理等）通过
            // SCM_RIGHTS 把已连接 fd 交给 Go，由 Go 完整 MITM 继续处理。
            go_fallback: arg(raw, "--go-fallback").or_else(|| {
                let p = cfg.get("go_fallback", "");
                if p.trim().is_empty() { None } else { Some(p) }
            }),
            go_decrypt: arg(raw, "--go-decrypt")
                .unwrap_or_else(|| "/etc/netsanitizer/go-decrypt.list".to_string()),
            go_block_3p: cfg.get("block_3p_cookies", "0").trim() == "1",
            h3_upstream_timeout_ms: arg(raw, "--h3-upstream-timeout-ms")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or_else(|| {
                    std::env::var("NETSANITIZER_H3_UPSTREAM_TIMEOUT_MS")
                        .ok()
                        .and_then(|v| v.trim().parse::<u64>().ok())
                        .or_else(|| cfg.get("h3_upstream_timeout_ms", "").trim().parse::<u64>().ok())
                        .unwrap_or(1100)
                })
                .clamp(200, 8000),
            hls_filter: cfg.get_bool("hls_filter", true),
            hls_skip_live: cfg.get_bool("hls_skip_live", true),
            passthrough: arg(raw, "--passthrough")
                .unwrap_or_else(|| "/etc/netsanitizer/passthrough.list".to_string()),
            learn: arg(raw, "--learn")
                .unwrap_or_else(|| cfg.get("pinning_state", "/etc/netsanitizer/learned.tsv")),
            cert_reject: arg(raw, "--cert-reject")
                .unwrap_or_else(|| "/etc/netsanitizer/cert-reject.tsv".to_string()),
            ad_hold: arg(raw, "--ad-hold")
                .unwrap_or_else(|| cfg.get("ad_hold_dir", "/etc/netsanitizer/ad-hold.d")),
            sni_block_file: arg(raw, "--sni-block")
                .unwrap_or_else(|| cfg.get("sni_block_file", "/etc/netsanitizer/sni_block.txt")),
            pg_anti: cfg.get_bool("anti_adblock", true),
            pg_behavior: cfg.get_bool("behavior_guard", true),
            pg_anti_mode: cfg.get("anti_mode", "shadow"),
            pg_behavior_mode: cfg.get("behavior_mode", "shadow"),
            pg_auto: cfg.get_bool("page_auto_enforce", true),
            pg_score: cfg.get_int("page_enforce_score", 8) as i32,
            pg_window: cfg.get_int("page_enforce_window", 600) as i32,
            page_log: cfg.get("page_event_log", "/tmp/netsanitizer-page-events.jsonl"),
            iqiyi_skip: cfg.get_bool("iqiyi_ad_skip", true),
            assistant: cfg.get_bool("assistant", true),
            assistant_token: cfg.get("assistant_token", ""),
            assistant_hotkey: cfg.get("assistant_hotkey", "Alt+A"),
            assistant_rules: assistant::normalize_rules_path(
                &arg(raw, "--assistant-rules")
                    .unwrap_or_else(|| cfg.get("assistant_rules", assistant::CUSTOM_RULES)),
            ),
            latent: cfg.get_bool("latent_enabled", true),
            latent_mode: cfg.get("latent_mode", "shadow").trim().to_ascii_lowercase(),
            latent_threshold: cfg
                .get("latent_threshold", "0.3")
                .trim()
                .parse::<f64>()
                .unwrap_or(0.3),
            latent_model: arg(raw, "--latent-model")
                .unwrap_or_else(|| cfg.get("latent_model", "/etc/netsanitizer/latent.model.json")),
            // 分片数优先级：CLI > 环境变量 > uci edge_shards > 自动（=tokio worker 数）。
            shards: parse_shards(
                arg(raw, "--shards")
                    .or_else(|| std::env::var("NETSANITIZER_EDGE_SHARDS").ok())
                    .or_else(|| {
                        let v = cfg.get("edge_shards", "0");
                        if v.trim().is_empty() { None } else { Some(v) }
                    })
                    .as_deref(),
                0,
                8,
            )
            .unwrap_or(0),
            h3_shards: parse_shards(
                arg(raw, "--h3-shards")
                    .or_else(|| std::env::var("NETSANITIZER_EDGE_H3_SHARDS").ok())
                    .or_else(|| {
                        let v = cfg.get("edge_h3_shards", "0");
                        if v.trim().is_empty() { None } else { Some(v) }
                    })
                    .as_deref(),
                0,
                8,
            )
            .unwrap_or(0),
            instance: arg(raw, "--instance")
                .and_then(|v| v.parse::<i64>().ok())
                .unwrap_or(0)
                .max(0),
            instances: arg(raw, "--instances")
                .and_then(|v| v.parse::<i64>().ok())
                .unwrap_or(1)
                .max(1),
            semhtml: {
                // HTML 语义净化：uci `semantic_html_mode`（默认 shadow）控制灰度，
                // 阈值可由命令行临时覆盖，方便不重启 uci 就调参与回滚。
                let mode = arg(raw, "--semantic-html-mode")
                    .unwrap_or_else(|| cfg.get("semantic_html_mode", "shadow"));
                let remove_at = arg(raw, "--semantic-html-remove-at")
                    .and_then(|v| v.parse::<f64>().ok())
                    .unwrap_or(4.5);
                let hide_at = arg(raw, "--semantic-html-hide-at")
                    .and_then(|v| v.parse::<f64>().ok())
                    .unwrap_or(3.0);
                netsanitizer_engine::semhtml::Cfg {
                    mode: netsanitizer_engine::semhtml::Mode::parse(&mode),
                    remove_at,
                    hide_at,
                }
            },
        })
    }
}

/// 解析分片数；`0` 表示“自动”，非法值返回 None 由调用方回退到默认。
fn parse_shards(raw: Option<&str>, min: usize, max: usize) -> Option<usize> {
    let v = raw?.trim().parse::<usize>().ok()?;
    Some(v.clamp(min, max))
}

struct State {
    rules: Arc<netsanitizer_engine::RuleSet>,
    rules_total: usize,
    rules_block: usize,
    rules_extended: usize,
    rules_css: usize,
    rules_rejected: usize,
    rules_rejected_samples: Vec<String>,
    client: TlsConnector,
    upstream: Option<String>,
    /// 已解析的 HTTP CONNECT 代理；None 表示全部直连。
    proxy: Option<upstream::ProxySpec>,
    upstream_fallback: bool,
    h3_client: quinn::ClientConfig,
    engine_socket: Option<String>,
    go_action_socket: Option<String>,
    /// Go 边缘状态文档（读取它的实时 total_urls/block，用于并入统计口径）。
    go_status_path: String,
    go_fallback: Option<String>,
    go_decrypt: Vec<String>,
    go_block_3p: bool,
    h3_upstream_timeout: std::time::Duration,
    hls_filter: bool,
    hls_skip_live: bool,
    /// 直通主机集合：静态 passthrough.list + 证书固定学习表（可热载/回写）。
    passthrough: RwLock<Vec<String>>,
    /// 学习表路径（与 Go policy 共用）。
    learn_path: String,
    /// (客户端, 主机) 证书固定预判表落盘路径。
    cert_reject_path: String,
    /// 预判表：key = `ip|host`，value = 失效时刻。
    cert_reject: Mutex<std::collections::HashMap<String, Instant>>,
    /// 上游 h2 连接池（同一 host 复用 TLS 连接，省掉握手）。
    upool: UpstreamPool,
    /// 广告承载域目录：命中不做长期学习直通。
    ad_hold: Vec<String>,
    /// SNI 前置阻断表：命中不做学习直通（拦截交给 guard 的 nft 规则）。
    sni_block: Vec<String>,
    /// Go policy 的 builtin 兼容直通名单（金融/系统更新/游戏平台/媒体 CDN 等）。
    /// 与 Go `policy.builtinPassthrough()` 保持同一份，双架构一致。
    builtin: Vec<String>,
    /// 当前学习直通主机数（概览「学习直通」用当前值，不是累计 learn_add）。
    learned_count: AtomicU64,
    /// 客户端中途断开连接数（serve_connection 报错计一次）。
    client_aborts: AtomicU64,
    /// 学习直通有效期（秒）。
    learn_ttl: u64,
    /// 已能正常解密并处理 HTML 主文档的 host 集合。
    /// 这类站点的 MITM 是通的，绝不能因为某次资源域握手失败就被学成整站直通
    /// （否则 HTML 静态删除、CSS、scriptlet、domguard 会长期全部失效）。
    doc_verified: Mutex<std::collections::HashSet<String>>,
    /// 上面那份集合的落盘路径（重启后仍生效，避免刚重启就被学成直通）。
    doc_verified_path: String,
    /// QUIC 证书被客户端拒绝的 host 短窗口表（只影响 QUIC，不影响 TCP 过滤）。
    /// 浏览器（BoringSSL）不接受本地 CA 的 QUIC 证书，会回退 TCP；
    /// 这属于客户端策略，绝不能当成「证书固定」去学习 TCP 直通，否则主文档站
    /// 会被整站放行，HTML 删除/CSS/domguard 全部失效。
    h3_reject: Mutex<std::collections::HashMap<String, Instant>>,
    dfi_blocks: Arc<dfi_block::DfiBlockList>,
    counters: Arc<edge_status::Counters>,
    /// 页面端反拦截引擎：注入脚本、事件收集、surrogate 与风险提升。
    page: Arc<pageguard::Engine>,
    page_log: Option<String>,
    page_log_lock: Mutex<()>,
    /// 页面端规则助手：脚本注入 + `/.well-known/netsanitizer-assistant/rules` 端点。
    assistant: Arc<assistant::Assistant>,
    /// 潜在特征影子模型（与 Go 共用 latent.model.json）。
    latent: &'static latent::Store,
    latent_on: bool,
    latent_mode: String,
    latent_threshold: f64,
    latent_pages: Arc<AtomicU64>,
    latent_candidates: Arc<AtomicU64>,
    /// 最近命中的影子候选（host/score/model），供概览观察候选分布。
    latent_recent: Arc<Mutex<std::collections::VecDeque<serde_json::Value>>>,
    iqiyi_skip: bool,
    /// HTML 语义净化（块级特征判定，先删后隐，不看域名）。
    semhtml: netsanitizer_engine::semhtml::Cfg,
    h3: H3Stats,
    started: Instant,
    runtime: Mutex<RuntimeLog>,
}

#[derive(Default)]
struct H3Stats {
    conns: AtomicU64,
    requests: AtomicU64,
    /// 真正的故障：协议错误、非 benign 的 accept 失败、h2 回退也失败。
    errors: AtomicU64,
    /// 上游 H3 建连/请求失败但已回退到 h2（可恢复，不该算故障）。
    upstream_fail: AtomicU64,
    /// 回退 h2 之后仍然失败（对客户端是 502）。
    fallback_failed: AtomicU64,
    handshake_failed: AtomicU64,
    fallbacks: AtomicU64,
    /// 握手成功但客户端一直不发请求（拿到对端 idle 超时前主动早断）。
    no_request: AtomicU64,
    /// H3 请求命中直通名单（不做改写）。
    passthrough: AtomicU64,
    /// QUIC ClientHello 预解析命中直通/证书固定主机，主动放弃证书、快速中止握手。
    pinned_abort: AtomicU64,
    /// 完成响应的 H3 请求数。
    request_done: AtomicU64,
    /// 上游 H3 能力负缓存命中次数（上次建连超时/失败，这次直接走 h2）。
    upstream_skip: AtomicU64,
    /// host -> 失效时刻：上次 H3 上游建连超时/失败，TTL 内不再试 H3，
    /// 避免每个请求都白等一个超时才回落 h2（实测 www.baidu.com 要卡 12s+）。
    no_h3: Mutex<std::collections::HashMap<String, Instant>>,
    /// 按 SNI 的 no-request 计数：用来回答"哪些站点 QUIC 握了手却不发请求"，
    /// 判断是客户端 QUIC 竞速放弃还是我们这边把请求丢了。
    no_req_by_sni: Mutex<std::collections::HashMap<String, u64>>,
    last_sni: Mutex<String>,
    last_reason: Mutex<String>,
}

/// H3 上游请求流。只在需要缓冲改写时读满；否则原样流式转发，
/// 避免视频/大文件把整个响应读进内存。
type H3Stream = h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

enum H3Body {
    Buffered(Bytes),
    Pass { prefix: Bytes, stream: H3Stream },
    Fallback(ProxyBody),
}

#[derive(Default)]
struct RuntimeLog {
    recent: VecDeque<edge_status::RecentHit>,
    traces: VecDeque<edge_status::Trace>,
    host_counts: HashMap<String, u64>,
    rule_counts: HashMap<String, u64>,
    total_ms: LatencySeries,
    match_ms: LatencySeries,
    connect_ms: LatencySeries,
    tls_ms: LatencySeries,
    ttfb_ms: LatencySeries,
    body_ms: LatencySeries,
    rewrite_ms: LatencySeries,
}

#[derive(Default)]
struct LatencySeries {
    count: u64,
    sum: f64,
    max: f64,
    samples: VecDeque<f64>,
}

impl LatencySeries {
    fn add(&mut self, ms: f64) {
        self.count += 1;
        self.sum += ms;
        if ms > self.max {
            self.max = ms;
        }
        self.samples.push_back(ms);
        while self.samples.len() > 256 {
            self.samples.pop_front();
        }
    }

    fn view(&self) -> serde_json::Value {
        if self.count == 0 {
            return serde_json::json!({ "count": 0 });
        }
        let mut sorted: Vec<f64> = self.samples.iter().copied().collect();
        sorted.sort_by(|a, b| a.total_cmp(b));
        serde_json::json!({
            "count": self.count,
            "p50_ms": quantile(&sorted, 0.50),
            "p95_ms": quantile(&sorted, 0.95),
            "p99_ms": quantile(&sorted, 0.99),
            "avg_ms": self.sum / self.count as f64,
            "max_ms": self.max,
        })
    }

    /// 多实例合并用的明细：除了分位数，还要原始样本（最近 256 条）和精确的 sum/max。
    /// 分位数不能跨进程相加或加权平均，必须把样本汇到一起重算，否则合并出来的
    /// p95 只是"各实例 p95 的某种平均"，会把长尾吃掉。
    fn detail(&self) -> serde_json::Value {
        if self.count == 0 {
            return serde_json::json!({ "count": 0, "sum": 0.0, "max": 0.0, "samples": [] });
        }
        let samples: Vec<f64> = self.samples.iter().map(|v| round3(*v)).collect();
        serde_json::json!({
            "count": self.count,
            "sum": self.sum,
            "max": self.max,
            "samples": samples,
        })
    }
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

/// 与 `LatencySeries::view` 完全一致的分位数取法（最近秩），保证单实例与
/// 多实例合并后的 p50/p95/p99 口径相同。
fn quantile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

/// 单次请求的分阶段耗时（毫秒）。全部字段都从 `Instant::now()` 打点得到，
/// 用来回答“卡在 TLS、上游 TTFB、读 Body 还是改写”这类问题。
#[derive(Default, Clone, Copy)]
struct RequestTiming {
    connect_ms: f64,
    tls_ms: f64,
    ttfb_ms: f64,
    body_ms: f64,
    rewrite_ms: f64,
}

/// 上游 h2 连接池。
///
/// 只池化 h2：`SendRequest` 可 clone、多路复用，响应体返回后连接仍可继续用，
/// 无须等待 body 读完（h1 必须等响应体结束才能复用，写错会串包，风险不值得）。
/// 每个 key 最多留 4 条，全局上限 `POOL_MAX`，空闲超过 `POOL_TTL` 丢弃。
struct PoolEntry {
    sender: hyper::client::conn::http2::SendRequest<ProxyBody>,
    /// 连接任务是否还活着：conn future 结束后置 false，避免把已关闭的连接发出去。
    alive: Arc<std::sync::atomic::AtomicBool>,
    at: Instant,
}

#[derive(Default)]
struct UpstreamPool {
    map: Mutex<HashMap<String, VecDeque<PoolEntry>>>,
}

const POOL_PER_HOST: usize = 4;
const POOL_MAX_KEYS: usize = 64;
const POOL_TTL: Duration = Duration::from_secs(90);

impl UpstreamPool {
    /// 取一条可复用的 h2 连接：失效/过期/连接已关闭的一律丢弃并计数。
    fn take(&self, key: &str, counters: &edge_status::Counters) -> Option<PoolEntry> {
        let mut map = self.map.lock().ok()?;
        let q = map.get_mut(key)?;
        while let Some(e) = q.pop_back() {
            let dead = !e.alive.load(std::sync::atomic::Ordering::Relaxed)
                || e.at.elapsed() > POOL_TTL
                || !e.sender.is_ready();
            if dead {
                counters.upstream_pool_stale.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            return Some(e);
        }
        map.remove(key);
        None
    }

    fn put(&self, key: String, entry: PoolEntry) {
        let Ok(mut map) = self.map.lock() else { return };
        if map.len() >= POOL_MAX_KEYS && !map.contains_key(&key) {
            // 先清一轮过期 key，仍有满额就放弃缓存（宁可少复用也不无限涨内存）。
            map.retain(|_, v| v.back().map(|e| e.at.elapsed() <= POOL_TTL).unwrap_or(false));
            if map.len() >= POOL_MAX_KEYS {
                return;
            }
        }
        let q = map.entry(key).or_default();
        if q.len() >= POOL_PER_HOST {
            q.pop_front();
        }
        q.push_back(entry);
    }

    fn len(&self) -> usize {
        self.map.lock().map(|m| m.values().map(|q| q.len()).sum()).unwrap_or(0)
    }
}

fn elapsed_ms(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1000.0
}

impl RuntimeLog {
    fn push_hit(&mut self, hit: edge_status::RecentHit) {
        *self.host_counts.entry(hit.host.clone()).or_insert(0) += 1;
        *self.rule_counts.entry(hit.rule.clone()).or_insert(0) += 1;
        self.recent.push_front(hit);
        while self.recent.len() > 30 {
            self.recent.pop_back();
        }
    }

    fn record_latency(&mut self, t: &RequestTiming) {
        self.connect_ms.add(t.connect_ms);
        self.tls_ms.add(t.tls_ms);
        self.ttfb_ms.add(t.ttfb_ms);
        self.body_ms.add(t.body_ms);
        self.rewrite_ms.add(t.rewrite_ms);
    }

    /// 落盘用的延迟明细（多实例合并的唯一数据源）。
    fn latency_detail(&self) -> serde_json::Value {
        serde_json::json!({
            "total": self.total_ms.detail(),
            "match": self.match_ms.detail(),
            "connect": self.connect_ms.detail(),
            "tls": self.tls_ms.detail(),
            "upstream": self.ttfb_ms.detail(),
            "body": self.body_ms.detail(),
            "rewrite": self.rewrite_ms.detail(),
        })
    }

    fn top_hosts(&self) -> Vec<edge_status::TopEntry> {        top_counts(&self.host_counts)
    }

    fn top_rules(&self) -> Vec<edge_status::TopEntry> {
        top_counts(&self.rule_counts)
    }

    fn push_trace(&mut self, trace: edge_status::Trace) {
        self.traces.push_front(trace);
        while self.traces.len() > 30 {
            self.traces.pop_back();
        }
    }
}

fn top_counts(map: &HashMap<String, u64>) -> Vec<edge_status::TopEntry> {
    let mut rows: Vec<edge_status::TopEntry> = map
        .iter()
        .map(|(name, count)| edge_status::TopEntry {
            name: name.clone(),
            count: *count,
        })
        .collect();
    rows.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
    rows.truncate(8);
    rows
}

struct CaIssuer {
    ca_cert: Certificate,
    ca_key: Mutex<KeyPair>,
    ca_der: CertificateDer<'static>,
    cache: Mutex<HashMap<String, Arc<CertifiedKey>>>,
    max_cache: usize,
}

impl std::fmt::Debug for CaIssuer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CaIssuer").finish_non_exhaustive()
    }
}

impl CaIssuer {
    fn issue(&self, host: &str) -> Result<Arc<CertifiedKey>, BoxError> {
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let host = if host.is_empty() {
            "localhost".to_string()
        } else {
            host
        };
        if let Ok(cache) = self.cache.lock() {
            if let Some(v) = cache.get(&host) {
                return Ok(v.clone());
            }
        }

        let mut params = CertificateParams::new(Vec::<String>::new())?;
        params.distinguished_name.push(DnType::CommonName, &host);
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        if let Ok(ip) = host.parse::<IpAddr>() {
            params.subject_alt_names.push(SanType::IpAddress(ip));
        } else {
            let dns = host
                .clone()
                .try_into()
                .map_err(|_| format!("invalid DNS name: {host}"))?;
            params.subject_alt_names.push(SanType::DnsName(dns));
        }

        let leaf_key = KeyPair::generate()?;
        let leaf_cert = {
            let ca_key = self.ca_key.lock().map_err(|_| "ca key poisoned")?;
            params.signed_by(&leaf_key, &self.ca_cert, &ca_key)?
        };
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
        let signing = rustls::crypto::ring::sign::any_supported_type(&key_der)
            .map_err(|e| format!("leaf signing key: {e}"))?;
        let ck = Arc::new(CertifiedKey::new(
            vec![leaf_cert.der().clone(), self.ca_der.clone()],
            signing,
        ));
        if let Ok(mut cache) = self.cache.lock() {
            if cache.len() >= self.max_cache.max(64) {
                cache.clear();
            }
            cache.insert(host, ck.clone());
        }
        Ok(ck)
    }
}

impl ResolvesServerCert for CaIssuer {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let host = hello.server_name().unwrap_or("localhost");
        match self.issue(host) {
            Ok(v) => Some(v),
            Err(e) => {
                eprintln!("netsanitizer-edge: issue cert for {host}: {e}");
                None
            }
        }
    }
}

fn auto_workers() -> usize {
    std::env::var("NETSANITIZER_TOKIO_WORKERS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|n| *n > 0)
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
                .clamp(1, 4)
        })
}

fn main() {
    // 规则自检（不 bind 端口、不动线上链路）：
    //   netsanitizer-edge --match-check /etc/netsanitizer/rules.d <url> [url...]
    // 用来回答"Rust 内容层到底会不会拦"，避免被 DNS/SNI 前置的 0 命中误导。
    let argv: Vec<String> = std::env::args().collect();
    if let Some(pos) = argv.iter().position(|a| a == "--match-check") {
        let dir = argv.get(pos + 1).cloned().unwrap_or_else(|| "/etc/netsanitizer/rules.d".into());
        let urls: Vec<String> = argv[pos + 2..].to_vec();
        let mut rules = netsanitizer_engine::RuleSet::new();
        if let Err(e) = rules.load_dir(std::path::Path::new(&dir)) {
            eprintln!("netsanitizer-edge: load rules {dir}: {e}");
            std::process::exit(2);
        }
        rules.finalize();
        println!(
            "rules: net={} block={} extended={} css={} rejected={}",
            rules.net_count(),
            rules.block_count(),
            rules.extended_count(),
            rules.css_count(),
            rules.rejected_count()
        );
        for url in urls {
            let host = url
                .split("://")
                .nth(1)
                .unwrap_or(&url)
                .split('/')
                .next()
                .unwrap_or("")
                .to_string();
            let hit = rules.match_request_cnames(&host, &url, "", "", "GET", &[]);
            println!(
                "{url} -> block={} redirect={} rule={} replace={}",
                hit.block,
                if hit.redirect.is_empty() { "-" } else { &hit.redirect },
                if hit.rule.is_empty() { "-" } else { &hit.rule },
                if hit.replace.is_some() { "yes" } else { "no" }
            );
        }
        return;
    }
    // 4 核路由器上 Tokio 默认 worker 数等于核数，但容器/绑核场景可能读到
    // 更多逻辑核；显式限制并允许环境变量覆盖，避免 8/16 个 worker 争抢
    // 4 个物理核导致上下文切换。blocking 池只给证书/文件等短任务，
    // 语义打分与 DFI 已拆到独立进程，不占用这里的 worker。
    let workers = auto_workers();
    let blocking = std::env::var("NETSANITIZER_BLOCKING_THREADS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(8);
    eprintln!("netsanitizer-edge: tokio workers={workers} blocking={blocking}");
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .max_blocking_threads(blocking)
        .thread_name("netsanitizer-edge")
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("netsanitizer-edge: runtime init failed: {e}");
            std::process::exit(1);
        }
    };
    if let Err(e) = rt.block_on(run()) {
        eprintln!("netsanitizer-edge: {e}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), BoxError> {
    edge_status::init_local_tz();
    let _ = rustls::crypto::ring::default_provider().install_default();
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let args = EdgeArgs::parse(&raw).map_err(|e| format!("args: {e}"))?;

    let mut rules = netsanitizer_engine::RuleSet::new();
    // $app 处置与 Go 端同口径：uci app_scope_drop=1 时整条丢弃，环境变量优先。
    let app_drop = match std::env::var("NETSANITIZER_APP_SCOPE_DROP") {
        Ok(v) => v.trim() == "1" || v.trim().eq_ignore_ascii_case("true"),
        Err(_) => edge_config::Config::load(&args.config)
            .map(|c| c.get_bool("app_scope_drop", true))
            .unwrap_or(false),
    };
    netsanitizer_engine::network::set_app_scope_drop(app_drop);
    // $jsonprune 原生剪枝开关：uci rust_jsonprune / 环境变量 NETSANITIZER_RUST_JSONPRUNE。
    // 关掉后退回"由 Go 响应动作处理"，用于个别站点被剪坏时快速止损。
    let json_prune_on = match std::env::var("NETSANITIZER_RUST_JSONPRUNE") {
        Ok(v) => {
            let t = v.trim().to_ascii_lowercase();
            !(t == "0" || t == "false" || t == "off")
        }
        Err(_) => edge_config::Config::load(&args.config)
            .map(|c| c.get_bool("rust_jsonprune", true))
            .unwrap_or(true),
    };
    JSON_PRUNE_ON.store(json_prune_on, Ordering::Relaxed);
    if Path::new(&args.rules_dir).is_dir() {
        rules.load_dir(Path::new(&args.rules_dir))?;
    }
    rules.finalize();
    let rules_total = rules.net_count();
    let rules_block = rules.block_count();
    let rules_extended = rules.extended_count();
    let rules_css = rules.css_count();
    let rules_rejected = rules.rejected_count();
    let rules_rejected_samples = rules.rejected_samples().to_vec();
    // 调试入口：NETSANITIZER_DUMP_NET=<path> 时加载完规则就把 net 清单写出并退出，
    // 用于与 Go 侧 netsanitizer-rules-audit -dump-net 精确对拍规则数差异。生产不设置该变量。
    if let Ok(p) = std::env::var("NETSANITIZER_DUMP_NET") {
        if !p.trim().is_empty() {
            let mut lines = rules.dump_net_rules();
            lines.sort();
            std::fs::write(&p, lines.join("\n") + "\n")?;
            eprintln!(
                "netsanitizer-edge: dump-net {lines} net_rules -> {p}",
                lines = lines.len()
            );
            std::process::exit(0);
        }
    }
    let rules = Arc::new(rules);

    let ca_path = PathBuf::from(&args.ca_dir);
    let (ca_params, ca_key, ca_der) = load_or_create_ca(&ca_path)?;
    // 用现有 CA 重新组装 issuer；叶证书签名只依赖 CA 公钥/私钥，链里仍放原始 ca.crt。
    let ca_cert = ca_params.self_signed(&ca_key)?;
    let issuer = Arc::new(CaIssuer {
        ca_cert,
        ca_key: Mutex::new(ca_key),
        ca_der,
        cache: Mutex::new(HashMap::new()),
        max_cache: 4096,
    });

    let mut server_config = ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(issuer.clone());
    server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(server_config));

    let client_config = build_client_config()?;
    let h3_client = build_quinn_client_config()?;
    let counters = Arc::new(edge_status::Counters::default());
    let dfi_blocks = Arc::new(dfi_block::DfiBlockList::new(args.dfi_block.clone()));
    dfi_blocks.clone().spawn_refresh();

    // 直通集合 = 静态 passthrough.list + 证书固定学习表（去重）。
    // builtin 兼容名单与 Go policy.builtinPassthrough 同份，单独存放以便
    // is_passthrough 分层判断，也便于日志区分“内置兼容”与“显式名单”。
    let builtin = builtin_passthrough();
    let mut passthrough = load_passthrough(&args.passthrough);
    let learned_hosts = load_learned(&args.learn);
    let learned_count = learned_hosts.len() as u64;
    // 可解密主文档站点的持久名单：与学习直通表相反，它用来阻止「学成整站直通」。
    let doc_verified_path = edge_config::Config::load(&args.config)
        .map(|c| c.get("doc_verified_state", "/etc/netsanitizer/doc-verified.txt"))
        .unwrap_or_else(|_| "/etc/netsanitizer/doc-verified.txt".to_string());
    for h in learned_hosts {
        if !passthrough.iter().any(|s| s == &h) {
            passthrough.push(h);
        }
    }
    if learned_count > 0 {
        eprintln!(
            "netsanitizer-edge: learned passthrough {learned_count} hosts from {}",
            args.learn
        );
    }
    let sni_block = load_host_list(&args.sni_block_file);
    warn_sni_passthrough_conflict(&sni_block, &passthrough, &builtin);

    let state = Arc::new(State {
        rules: rules.clone(),
        rules_total,
        rules_block,
        rules_extended,
        rules_css,
        rules_rejected,
        rules_rejected_samples,
        client: TlsConnector::from(client_config),
        upstream: args.upstream.clone(),
        proxy: args.upstream.as_deref().and_then(|raw| {
            let spec = upstream::parse_proxy(raw);
            if spec.is_none() && !raw.trim().is_empty() {
                eprintln!("netsanitizer-edge: upstream_proxy {raw} unsupported (only http:// CONNECT), using direct");
            }
            spec
        }),
        upstream_fallback: args.upstream_fallback,
        h3_client,
        engine_socket: args.engine_socket.clone(),
        go_action_socket: args.go_action_socket.clone(),
        go_status_path: args.go_status_path.clone(),
        go_fallback: args.go_fallback.clone(),
        go_decrypt: load_passthrough(&args.go_decrypt),
        go_block_3p: args.go_block_3p,
        h3_upstream_timeout: std::time::Duration::from_millis(args.h3_upstream_timeout_ms),
        hls_filter: args.hls_filter,
        hls_skip_live: args.hls_skip_live,
        passthrough: RwLock::new(passthrough),
        learn_path: args.learn.clone(),
        cert_reject_path: args.cert_reject.clone(),
        cert_reject: Mutex::new(std::collections::HashMap::new()),
        upool: UpstreamPool::default(),
        ad_hold: load_ad_hold(&args.ad_hold),
        sni_block,
        builtin,
        learned_count: AtomicU64::new(learned_count),
        client_aborts: AtomicU64::new(0),
        doc_verified_path: doc_verified_path.clone(),
        h3_reject: Mutex::new(std::collections::HashMap::new()),
        doc_verified: {
            let mut set = std::collections::HashSet::new();
            if !doc_verified_path.is_empty() {
                if let Ok(text) = std::fs::read_to_string(&doc_verified_path) {
                    for line in text.lines() {
                        let h = line.trim().to_ascii_lowercase();
                        if !h.is_empty() && h.contains('.') {
                            set.insert(h);
                        }
                    }
                }
            }
            Mutex::new(set)
        },
        learn_ttl: {
            let ttl = edge_config::Config::load(&args.config)
                .map(|c| c.get_int("passthrough_ttl", 14400))
                .unwrap_or(14400);
            if ttl <= 0 {
                14400
            } else {
                ttl as u64
            }
        },
        dfi_blocks: dfi_blocks.clone(),
        counters: counters.clone(),
        page: Arc::new(pageguard::Engine::new(pageguard::Config {
            anti: args.pg_anti,
            behavior: args.pg_behavior,
            anti_mode: args.pg_anti_mode.clone(),
            behavior_mode: args.pg_behavior_mode.clone(),
            auto_enforce: args.pg_auto,
            enforce_score: args.pg_score,
            risk_window: std::time::Duration::from_secs(args.pg_window.max(60) as u64),
        })),
        page_log: {
            let p = args.page_log.trim().to_string();
            if p.is_empty() {
                None
            } else {
                Some(p)
            }
        },
        page_log_lock: Mutex::new(()),
        assistant: Arc::new(assistant::Assistant::new(assistant::Config {
            enabled: args.assistant,
            token: args.assistant_token.clone(),
            hotkey: args.assistant_hotkey.clone(),
            rules_path: args.assistant_rules.clone(),
        })),
        latent: latent::shared(&args.latent_model),
        latent_on: args.latent,
        latent_mode: args.latent_mode.clone(),
        latent_threshold: args.latent_threshold,
        latent_pages: Arc::new(AtomicU64::new(0)),
        latent_candidates: Arc::new(AtomicU64::new(0)),
        latent_recent: Arc::new(Mutex::new(std::collections::VecDeque::new())),
        iqiyi_skip: args.iqiyi_skip,
        semhtml: args.semhtml.clone(),
        h3: H3Stats::default(),
        started: Instant::now(),
        runtime: Mutex::new(RuntimeLog::default()),
    });

    // 接收面分片：默认跟随 tokio worker 数（4 核 → 4 个 listener）。
    // 分片之间共享 Arc<State>（规则集、计数器、证书/指纹缓存），所以这不是
    // 多进程：没有 N 倍内存，也没有状态文件分裂问题。
    let shards = if args.shards == 0 {
        auto_workers()
    } else {
        args.shards
    };
    let h3_shards = if args.h3_shards == 0 {
        shards.min(2)
    } else {
        args.h3_shards
    };
    let listeners = bind_transparent_shards(&args.listen, shards, args.instances > 1)?;
    let local = listeners[0].local_addr()?;
    let h3_sockets = bind_udp_transparent_shards(&args.h3_listen, h3_shards, args.instances > 1)?;
    let h3_shards_now = h3_sockets.len();
    if args.instances > 1 {
        eprintln!(
            "netsanitizer-edge: instance {}/{} with {shards} tcp + {h3_shards_now} h3 shards; \
             multi-process holds N copies of rule-set+cert cache — prefer single-process \
             multi-shard if RAM-bound",
            args.instance, args.instances
        );
    }
    for socket in h3_sockets {
        // 每个 endpoint 独立 ServerConfig：rustls 的 ServerConfig 不实现 Clone，
        // 会话票据密钥按 endpoint 各自生成，不影响客户端（同一 CA/叶证书）。
        let cfg_h3 = build_h3_server_config(issuer.clone(), &state)?;
        let endpoint = QuicEndpoint::new(
            EndpointConfig::default(),
            Some(cfg_h3),
            socket,
            Arc::new(TokioRuntime),
        )?;
        let h3_state = state.clone();
        tokio::spawn(async move { serve_h3(endpoint, h3_state).await });
    }

    // 直通名单热载：静态 passthrough.list 与证书固定学习表变化后 30 秒内生效。
    // 多实例各自持有直通集合，读同一个文件即可保持跨实例一致。
    state.load_cert_reject();
    spawn_passthrough_reload(
        Arc::downgrade(&state),
        args.passthrough.clone(),
        args.learn.clone(),
    );

    // DNS 与 H1/H2/H3 共用同一份 RuleSet 和计数器。dns_listen 为 off/空时
    // 只用于 staging：生产切流前必须显式打开 15353/15354。
    let dns_addr = args.dns_listen.trim();
    if dns_addr != "off" && dns_addr != "0" && !dns_addr.is_empty() {
        let addr: SocketAddr = dns_addr
            .parse()
            .map_err(|e| format!("dns listen {dns_addr}: {e}"))?;
        let upstreams = parse_upstreams(&args.dns_upstream);
        let mut dns_srv = edge_dns::DnsServer::new(
            rules.clone(),
            upstreams,
            counters.clone(),
            args.dns_map.clone(),
        );
        // P0-1：DNS 层必须先认直通。passthrough.list / 学习直通 / 内置兼容名单
        // 里的域如果在 DNS 层被 NXDOMAIN，客户端根本走不到 TLS 层，HTTP 层的
        // 放行永远没机会生效——这就是「直通无效」假故障的根因（Go 已修）。
        let st = state.clone();
        dns_srv = dns_srv.with_bypass(Arc::new(move |h: &str| st.is_passthrough(h)));
        // sni_block 精确 host 在 DNS 层优先级最高（与 TLS 层同序），否则
        // builtin 里的整域直通（byteimg.com 等）会先放行其广告子域。
        dns_srv = dns_srv.with_sni_block(load_host_list(&args.sni_block_file));
        // P0-2：spyware/反追踪几十万条只进 DNS 前置阻断，与 Go dnsblock 同目录。
        let dns_only = Arc::new(netsanitizer_engine::dns_only::Manager::new(&args.dns_only));
        let dns_only_count = dns_only.count();
        let dns_only_allow = dns_only.allow_count();
        DNS_ONLY_DOMAINS.store(dns_only_count as u64, Ordering::Relaxed);
        DNS_ONLY_ALLOW.store(dns_only_allow as u64, Ordering::Relaxed);
        eprintln!(
            "netsanitizer-edge dns-only: {} domains (+{} allow) from {}",
            dns_only_count, dns_only_allow, args.dns_only
        );
        dns_srv = dns_srv.with_dns_only(dns_only.clone());
        dns_srv.set_doh_block(args.doh_block);
        // MAC 还原：dnsmasq `add-mac` 的 option 65001 → `host (ip)`，用于安全观察归属。
        dns_srv = dns_srv.with_clients(Arc::new(netsanitizer_engine::clientid::Resolver::new()));
        // DNS 安全观察：默认 shadow 只打分；block 模式才在超阈值时 NXDOMAIN。
        if args.dns_security {
            let mut cfg = netsanitizer_engine::dns_security::Config::default();
            cfg.mode = args.dns_security_mode.trim().to_ascii_lowercase();
            // 不能沿用 `/tmp/netsanitizer-security/dns.json`：Go 的 dnssecurity 也在写同一个文件，
            // 两边每 5 秒互相覆盖，概览会看到对方的 mode/queries。Rust 用带 rust- 前缀的文件。
            cfg.status_path = std::env::var("NETSANITIZER_DNS_SECURITY_STATUS")
                .unwrap_or_else(|_| "/tmp/netsanitizer-security/rust-dns.json".to_string());
            cfg.event_path = std::env::var("NETSANITIZER_DNS_SECURITY_EVENT")
                .unwrap_or_else(|_| "/tmp/netsanitizer-security/rust-events.jsonl".to_string());
            let sec = netsanitizer_engine::dns_security::Monitor::new(cfg);
            eprintln!(
                "netsanitizer-edge dns-security: mode={} (block_score={})",
                sec.mode(),
                85
            );
            sec.clone().spawn_flush();
            let _ = DNS_SECURITY.set(sec.clone());
            dns_srv = dns_srv.with_security(sec);
        }
        // CNAME 共享表：每实例一个文件，HTTP 侧每 15 秒汇总一次。
        dns_srv = dns_srv.with_cname_sink(format!(
            "{}/cname-{}.json",
            args.dns_cname_dir.trim_end_matches('/'),
            args.instance
        ));
        let _ = EDNS_MAC_STRIPPED.set(dns_srv.edns_mac_stripped());
        // 订阅更新后无需重启：目录指纹（名字+大小+mtime）变化即重建快照。
        {
            let mgr = dns_only.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    if mgr.reload_if_changed() {
                        eprintln!("netsanitizer-edge dns-only: reloaded {} domains", mgr.count());
                    }
                }
            });
        }
        let dns = Arc::new(dns_srv);
        tokio::spawn(async move {
            if let Err(e) = dns.serve(addr).await {
                eprintln!("netsanitizer-edge dns: {e}");
            }
        });
    } else {
        eprintln!("netsanitizer-edge: dns disabled");
    }
    // CNAME 共享表汇总：各实例每 15 秒写自己的文件，这里把目录下所有实例文件
    // 合成一张别名表，HTTP 层匹配时把 `host` 的 CNAME 尾目标作为 alias 一起比对，
    // 这样只写在 CNAME 目标上的规则（CNAME cloaking）也能命中。
    spawn_cname_loader(args.dns_cname_dir.clone());
    println!(
        "netsanitizer-edge {} listen={} h3={} rules={} block={} extended={} ca={} upstream={}",
        env!("CARGO_PKG_VERSION"),
        local,
        args.h3_listen,
        rules_total,
        rules_block,
        rules_extended,
        args.ca_dir,
        args.upstream.as_deref().unwrap_or("original-dst")
    );

    spawn_status(
        args.status_path.clone(),
        args.listen.clone(),
        dns_addr.to_string(),
        args.ca_dir.clone(),
        args.dns_mode.clone(),
        args.instance,
        args.instances,
        listeners.len(),
        h3_shards_now,
        args.status_aggregate.clone(),
        state.clone(),
    );

    println!(
        "netsanitizer-edge: accept shards={} (reuseport) h3 shards={} instance={}/{}",
        listeners.len(),
        h3_shards_now,
        args.instance,
        args.instances
    );

    // 每个 listener 一个 accept 任务：内核用四元组哈希把新连接分给不同
    // socket，避免所有连接抢同一个 accept 队列（单 accept 任务在突发
    // 建连时是明显的串行点）。计数器/规则集都在共享 State 里，无需聚合。
    for listener in listeners {
        let acceptor = acceptor.clone();
        let state = state.clone();
        tokio::spawn(async move { accept_loop(listener, acceptor, state).await });
    }
    std::future::pending::<()>().await;
    Ok(())
}

async fn accept_loop(listener: TcpListener, acceptor: TlsAcceptor, state: Arc<State>) {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let acceptor = acceptor.clone();
                let state = state.clone();
                tokio::spawn(async move {
                    handle_conn(stream, peer, acceptor, state).await;
                });
            }
            Err(e) => {
                eprintln!("netsanitizer-edge: accept: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// 回环判定：双栈监听上来的回环地址是 `::ffff:127.0.0.1`（IPv4-mapped），
/// 而 `Ipv6Addr::is_loopback()` 只认真 `::1`，直接用它会把本地探针当成外网流量。
/// 80 端口首字节判定：这是不是一个 HTTP/1.x 请求。
///
/// 只做“要不要交给 hyper”的粗筛：
/// - 首字节 0x16 是 TLS ClientHello（把 TLS 跑在 80 的站点很常见）→ 不是 HTTP；
/// - 方法必须全是 ASCII 大写字母、后跟空格；
/// - 目标必须是 `/`、`*` 或 `http`（absolute-form）；
/// - 首行 120 字节内必须出现 `HTTP/`。
///
/// 判不出来时一律当 HTTP（交给 hyper 走完整过滤），宁可多过滤也不误直通。
async fn looks_like_http(stream: &tokio::net::TcpStream) -> bool {
    let mut buf = [0u8; 256];
    let mut got = 0usize;
    // 客户端可能在 SYN-ACK 之后才发数据，最多等 300ms、读够首行。
    for _ in 0..30 {
        match stream.peek(&mut buf[got..]).await {
            Ok(0) => break,
            Ok(n) => {
                got += n;
                if buf[..got].windows(2).any(|w| w == b"\r\n") || got >= buf.len() {
                    break;
                }
            }
            Err(_) => break,
        }
        if got == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }
    if got == 0 {
        // 一个字节都没有：可能是客户端先等我们说，交给 hyper 由它超时。
        return true;
    }
    if buf[0] == 0x16 {
        return false;
    }
    let head = &buf[..got];
    let line_end = head
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(head.len());
    let line = &head[..line_end];
    let Some(sp1) = line.iter().position(|b| *b == b' ') else {
        return false;
    };
    let method = &line[..sp1];
    if method.is_empty()
        || method.len() > 16
        || !method.iter().all(|b| b.is_ascii_uppercase())
    {
        return false;
    }
    let rest = &line[sp1 + 1..];
    if rest.is_empty() {
        return false;
    }
    let target_ok = rest[0] == b'/' || rest[0] == b'*' || rest.starts_with(b"http");
    if !target_ok {
        return false;
    }
    // 版本串缺失（HTTP/0.9 裸 GET）也放过去，交给 hyper 报更精确的错误。
    true
}

fn ip_is_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6
                    .to_ipv4_mapped()
                    .map(|v4| v4.is_loopback())
                    .unwrap_or(false)
        }
    }
}

async fn handle_conn(stream: TcpStream, peer: SocketAddr, acceptor: TlsAcceptor, state: Arc<State>) {    let orig = stream.local_addr().unwrap_or(peer);
    let scheme = if orig.port() == 80 { "http" } else { "https" };

    // 证书固定/mTLS 站点、无 SNI、ECH、仅 RSA 客户端、以及显式 go-decrypt
    // 列表：Rust 先 peek ClientHello 判断自己能不能安全终止。不能则把已连接
    // fd 用 SCM_RIGHTS 递给 Go，由 Go 继续 TLS 终止与改写；失败才直通。
    let mut sni_hint: Option<String> = None;
    if scheme == "https" {
        let hello = peek_hello(&stream).await;
        let has_hello = hello.is_some();
        let info = hello.unwrap_or_default();
        sni_hint = info.sni.clone();
        // 本地健康探针只做 TCP connect 后立刻关闭，没有 ClientHello；
        // 直接放掉，避免每 2 秒一次 tls handshake eof 污染 tls_failures。
        if !has_hello && ip_is_loopback(peer.ip()) {
            return;
        }
        // 本地健康探针/自连（目标或对端是回环）即使带了 ClientHello 也没有 SNI：
        // 这类连接既不该委派给 Go，也不该回源——旧逻辑会把 127.0.0.1:28080 委派
        // 给 Go，Go 重启窗口里每 2s 刷一次 “Connection refused”，随后又回源到
        // 自己（实测一分钟 870 次假故障）。
        if info.sni.is_none() && (ip_is_loopback(peer.ip()) || ip_is_loopback(orig.ip())) {
            return;
        }
        if let Some(host) = info.sni.as_deref() {
            // 握手尝试总数（含被阻断的）：概览「过滤占比」的 SNI 层分母。
            state.counters.sni_total.fetch_add(1, Ordering::Relaxed);
            // 握手级 SNI 前置阻断：命中广告 host 直接掐断，作为 guard nft 层的应用层兜底。
            // 必须先于 is_passthrough（尤其 builtin 里的 byteimg.com 这类整域直通），
            // 保证 ad-sign.byteimg.com 等子域即使整域直通也仍被阻断。
            if state.is_sni_block(host) {
                state.counters.sni_block_local.fetch_add(1, Ordering::Relaxed);
                eprintln!("netsanitizer-edge: sni-block {host} (handshake)");
                log_event("sni", "rust", host, &format!("tls://{host}"), "sni-block", &peer.ip().to_string());
                return;
            }
            if state.is_passthrough(host) {
                state.counters.passthrough.fetch_add(1, Ordering::Relaxed);
                if let Err(e) = splice_passthrough(stream, orig, host, &state).await {
                    note_passthrough_error(&state, &e.to_string());
                    eprintln!("netsanitizer-edge: passthrough {host} -> {orig}: {e}");
                }
                return;
            }
        }
        if let Some(reason) = state.delegate_reason(&info) {
            let host = info.sni.clone().unwrap_or_else(|| orig.ip().to_string());
            match delegate_fd_to_go(&state, stream.as_raw_fd()) {
                Ok(()) => {
                    state.counters.go_delegate.fetch_add(1, Ordering::Relaxed);
                    eprintln!("netsanitizer-edge: delegate {reason} {host} -> go");
                    return;
                }
                Err(e) => {
                    state.counters.go_delegate_fail.fetch_add(1, Ordering::Relaxed);
                    eprintln!("netsanitizer-edge: delegate {reason} {host} failed: {e}");
                    state.counters.passthrough.fetch_add(1, Ordering::Relaxed);
                    if let Err(e) = splice_passthrough(stream, orig, &host, &state).await {
                        note_passthrough_error(&state, &e.to_string());
                        eprintln!("netsanitizer-edge: fallback passthrough {host} -> {orig}: {e}");
                    }
                    return;
                }
            }
        }
    }

    if scheme == "http" {
        // 明文 HTTP 走的是完整的 proxy_request（有过滤、有 total_urls），
        // 不是 splice 直通。以前这里记 passthrough，把“直通放行量”抬高了，
        // 概览上无法据此判断直通是否异常。
        state.counters.plain_http.fetch_add(1, Ordering::Relaxed);
        // 80 端口上并不都是 HTTP：有把 TLS 跑在 80 的站点、私有协议、以及
        // tproxy 抓到的裸 IP 空连接。以前一律喂给 hyper，行程 57 次 invalid URI
        // + 19 次 invalid HTTP version + 5 次 invalid method，每条都直接断连；
        // 这里先按首字节判一次，不像 HTTP 就原样直通，别把用户流量当错误丢掉。
        if !looks_like_http(&stream).await {
            state.counters.http_nonhttp.fetch_add(1, Ordering::Relaxed);
            state.counters.passthrough.fetch_add(1, Ordering::Relaxed);
            let label = orig.ip().to_string();
            if let Err(e) = splice_passthrough(stream, orig, &label, &state).await {
                note_passthrough_error(&state, &e.to_string());
                eprintln!("netsanitizer-edge: non-http passthrough {orig}: {e}");
            }
            return;
        }
        let io = TokioIo::new(stream);
        serve_http(io, orig, peer, scheme, state).await;
        return;
    }

    // 证书固定预判：同一客户端上次已经被这台主机的证书固定拒过，
    // 直接按字节直通，不再白做一次注定失败的 MITM（每次失败用户都要重试）。
    if let Some(sni) = sni_hint.as_deref() {
        if state.cert_reject_hit(peer.ip(), sni) {
            state.counters.cert_reject_skip.fetch_add(1, Ordering::Relaxed);
            state.counters.passthrough.fetch_add(1, Ordering::Relaxed);
            if let Err(e) = splice_passthrough(stream, orig, sni, &state).await {
                note_passthrough_error(&state, &e.to_string());
                eprintln!("netsanitizer-edge: cert-reject passthrough {sni} -> {orig}: {e}");
            }
            return;
        }
    }

    let tls = match acceptor.accept(stream).await {
        Ok(v) => {
            state.counters.decrypt.fetch_add(1, Ordering::Relaxed);
            v
        }
        Err(e) => {
            state.counters.tls_failures.fetch_add(1, Ordering::Relaxed);
            let msg = e.to_string();
            // 客户端拒绝我们的证书 = 目标站做了证书固定/mTLS，MITM 不可能成功。
            // 立即学成直通，否则该 App 每次连接都会失败（红果/抖音即属此类）。
            if msg.contains("alert received")
                || msg.contains("certificate")
                || msg.contains("CertificateUnknown")
            {
                if let Some(sni) = sni_hint.as_deref() {
                    state.learn_host(sni, "client-cert-reject");
                    // 再记一条「这个客户端 + 这台主机」的预判，后续连接直接直通。
                    state.cert_reject_record(peer.ip(), sni);
                }
            }
            eprintln!("netsanitizer-edge: tls handshake {peer}: {e}");
            return;
        }
    };
    let io = TokioIo::new(tls);
    serve_http(io, orig, peer, scheme, state).await;
}

async fn serve_http<I>(io: I, orig: SocketAddr, peer: SocketAddr, scheme: &'static str, state: Arc<State>)
where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let state_for_abort = state.clone();
    let service = service_fn(move |req| {
        let state = state.clone();
        async move { Ok::<_, Infallible>(proxy_request(req, orig, peer, scheme, state).await) }
    });
    let builder = AutoBuilder::new(TokioExecutor::new());
    if let Err(e) = builder.serve_connection(io, service).await {
        // 上游失败已在 proxy_request 内转成 502 响应，不会冒泡到这里；
        // serve_connection 报错基本是客户端半途断开/重置连接。
        let msg = e.to_string();
        if msg.contains("reset")
            || msg.contains("broken pipe")
            || msg.contains("incomplete")
            || msg.contains("EOF")
            || msg.contains("disconnected")
            || msg.contains("abort")
        {
            state_for_abort.client_aborts.fetch_add(1, Ordering::Relaxed);
        }
        eprintln!("netsanitizer-edge: http {orig}: {e}");
    }
}

async fn proxy_request(
    mut req: Request<Incoming>,
    orig: SocketAddr,
    peer: SocketAddr,
    scheme: &'static str,
    state: Arc<State>,
) -> Response<ProxyBody> {
    let started = Instant::now();
    state.counters.total_urls.fetch_add(1, Ordering::Relaxed);
    let client = peer.ip().to_string();
    let proto = if req.version() == hyper::Version::HTTP_2 {
        "HTTP/2"
    } else {
        "HTTP/1.1"
    };

    let host_header = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .or_else(|| req.uri().host().map(str::to_string))
        .unwrap_or_default();
    let (host, _) = split_host(&host_header);
    if host.is_empty() {
        return text_response(StatusCode::BAD_REQUEST, "missing Host");
    }

    let path = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/")
        .to_string();
    let raw_url = format!("{scheme}://{host}{path}");
    // 页面端 pageguard 的同源上报端点必须在本机处理，不能转发给源站，
    // 否则站点会看到凭空多出的 /.well-known 请求（Go 侧同样在本地拦下）。
    if path.split('?').next().unwrap_or("") == assistant::PATH {
        return assistant_response(req, &state, host.as_str()).await;
    }
    if path.starts_with("/.well-known/netsanitizer-page/event") {
        return page_event_response(req, &state, &host, &client).await;
    }
    let referer = header_str(&req, header::REFERER);
    let method = req.method().as_str().to_string();
    // 没有 Referer 时页面域必须留空，不能默认成请求 host 自身：
    // 默认成自身会让 `$~3p`（第一方）在所有直连请求上恒成立，于是
    // `/assets/jquery/api100.js?type=$~3p` 这类没有 host 限定的路径规则
    // 把 v.qq.com 自己的 api100.js 判成“第一方广告”403，播放器脚本缺失、页面白屏。
    // 页面域未知时，$domain / $3p / $~3p 一律不成立（无法证明，就不能据此拦）。
    let page_host = host_from_url(&referer).unwrap_or_default();
    let sec_site = header_str(&req, HeaderName::from_static("sec-fetch-site"));
    let dest = header_str(&req, HeaderName::from_static("sec-fetch-dest"));
    let mut go_ctx = GoCtx {
        host: host.clone(),
        url: raw_url.clone(),
        method: method.clone(),
        dest,
        referer: referer.clone(),
        page_host,
        sec_site: sec_site.clone(),
    };
    let mut go_flags = 0u8;
    let mut go_strip_cookie = false;

    // DFI 只产出高置信度域名；按 host 后缀匹配，不按裸 IP 匹配。
    // 文档导航/页面静态资源不参与 DFI host 封禁：DFI 判的是流量形状，
    // 一条 video-stream 误判不能连带封掉整站文档。
    let dfi_doc_bypass = dfi_document_bypass(&go_ctx.dest, &path, &header_str(&req, header::ACCEPT))
        // DFI 判的是“视频流形状”，只允许对明确的媒体请求执行 host 封禁。
        // 旧逻辑只看 dest/后缀，Service Worker、XHR、App 直连（无 Sec-Fetch-Dest、
        // Accept: */*）会漏过白名单：v.qq.com/、v.qq.com/pwa-sw.js、
        // fe-static.deepseek.com 的静态资源都曾被 dfi:video-stream 打成 403（白屏）。
        || !dfi_media_request(&method, &path, &header_str(&req, header::ACCEPT))
        // 共享视频 CDN 上正片与广告分片同源同 host，host 级封禁在物理上不可分，
        // 一律交给 path/bucket 规则处理。
        || dfi_content_host(&host);
    if !dfi_doc_bypass {
        if let Some(e) = state.dfi_blocks.lookup(&host) {
            state.counters.dfi_block_hits.fetch_add(1, Ordering::Relaxed);
            state.counters.block.fetch_add(1, Ordering::Relaxed);
            state.counters.blocked_urls.fetch_add(1, Ordering::Relaxed);
            let rule = if e.class.is_empty() { "dfi".to_string() } else { format!("dfi:{}", e.class) };
            record_dfi_hit(&state, &client, &host, &raw_url, &rule);
            let timing = RequestTiming::default();
            record_trace(&state, &client, proto, &host, &raw_url, "block", &rule, started, 0.0, &timing);
            return block_response(&host, &rule);
        }
    }

    let match_started = Instant::now();
    // CNAME cloaking：只写在 CNAME 目标上的规则，靠 DNS 侧共享的别名表参与匹配。
    let alias = cname_alias(&host);
    let aliases: Vec<String> = alias.iter().cloned().collect();
    let hit = state
        .rules
        .match_request_cnames(&host, &raw_url, "", &referer, &method, &aliases);
    let match_ms = match_started.elapsed().as_secs_f64() * 1000.0;
    let mut timing = RequestTiming::default();
    if !hit.redirect.is_empty() {
        state.counters.block.fetch_add(1, Ordering::Relaxed);
        state.counters.blocked_urls.fetch_add(1, Ordering::Relaxed);
        let rule = if hit.rule.is_empty() { "redirect".to_string() } else { hit.rule.to_string() };
        record_hit(&state, &client, &host, &raw_url, &rule, "redirect");
        record_trace(&state, &client, proto, &host, &raw_url, "redirect", &rule, started, match_ms, &timing);
        return redirect_response(&hit.redirect);
    }
    if hit.block {
        // 明确的动态反拦截 loader 在 enforce（或该 host 已过风险线）时用惰性替代脚本，
        // 直接 403 会把页面打空，反而暴露“被拦截”。导航文档不替换。
        if let Some(kind) = anti_surrogate(&state, &host, &raw_url, &go_ctx.dest) {
            let rule = format!("anti-surrogate:{kind}");
            record_hit(&state, &client, &host, &raw_url, &rule, "anti");
            record_trace(&state, &client, proto, &host, &raw_url, "surrogate", &rule, started, match_ms, &timing);
            state.page.record(pageguard::Event {
                typ: "anti".into(),
                kind: "surrogate".into(),
                host: host.clone(),
                url: raw_url.clone(),
                detail: kind.to_string(),
                ..Default::default()
            });
            return surrogate_response(kind);
        }
        state.counters.block.fetch_add(1, Ordering::Relaxed);
        state.counters.blocked_urls.fetch_add(1, Ordering::Relaxed);
        let rule = if hit.rule.is_empty() { "rule".to_string() } else { hit.rule.to_string() };
        record_hit(&state, &client, &host, &raw_url, &rule, "rule");
        record_trace(&state, &client, proto, &host, &raw_url, "block", &rule, started, match_ms, &timing);
        return block_response(&host, &rule);
    }

    apply_request_actions(&mut req, &hit);
    if let Some(socket) = state.go_action_socket.as_deref() {
        let need = hit.url_transform.is_some() || state.go_block_3p;
        if need {
            let cookie = header_str(&req, header::COOKIE);
            if let Some(r) = go_request_action(socket, &go_ctx, &cookie).await {
                go_flags = r.flags;
                go_strip_cookie = r.strip_cookie;
                if !r.url.is_empty() && r.url != go_ctx.url {
                    if let Ok(uri) = r.url.parse::<Uri>() {
                        *req.uri_mut() = uri;
                        go_ctx.url = r.url.clone();
                    }
                }
                if go_strip_cookie {
                    req.headers_mut().remove(header::COOKIE);
                } else if !cookie.is_empty() && r.cookie != cookie {
                    if r.cookie.is_empty() {
                        req.headers_mut().remove(header::COOKIE);
                    } else if let Ok(v) = HeaderValue::from_str(&r.cookie) {
                        req.headers_mut().insert(header::COOKIE, v);
                    }
                }
            }
        }
    }
    // 隐私头（隐身模式）：声明不接受追踪、去掉 Chrome 实验分组 ID。
    // 与 DNS/SNI/URL 规则无关，只改请求头，不依赖任何域名名单。
    apply_privacy_headers(req.headers_mut());
    let path = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/")
        .to_string();

    let result = match forward(req, &host, &path, orig, scheme, &state, &mut timing).await {
        Ok(resp) => {
            transform_response(
                resp,
                &host,
                &state,
                &hit,
                &go_ctx,
                go_flags,
                go_strip_cookie,
                &mut timing,
            )
            .await
        }
        Err(e) => {
            state.counters.errors.fetch_add(1, Ordering::Relaxed);
            state.counters.err_forward.fetch_add(1, Ordering::Relaxed);
            eprintln!("netsanitizer-edge: forward {host}: {e}");
            text_response(StatusCode::BAD_GATEWAY, &format!("upstream error: {e}"))
        }
    };
    record_trace(&state, &client, proto, &host, &raw_url, "pass", "", started, match_ms, &timing);
    result
}

/// 拦截事件落盘：`/tmp/netsanitizer-block-events.jsonl`。
///
/// 概览「最近拦截」、日志页、DFI 训练都从这份文件取数，但历史上只有 Go 侧会写。
/// DNS 层与 SNI 层是 **Rust 边缘自己做**的判定，只在内存里累加计数器，
/// 结果就是「手机刷抖音/红果时界面上一片空白」——拦截确实发生了，但看不见。
///
/// 去重：同一 (kind, host, rule) 60 秒内只写一条。DNS 拦截一秒钟可能有几十条，
/// 不去重会把文件刷爆，也会把概览的「最近拦截」冲成同一行重复。
pub fn log_event(kind: &str, engine: &str, host: &str, url: &str, rule: &str, client: &str) {
    const PATH: &str = "/tmp/netsanitizer-block-events.jsonl";
    const DEDUP_SECS: u64 = 60;
    const PER_SEC_CAP: u32 = 40;

    static SEEN: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<String, u64>>> =
        std::sync::OnceLock::new();
    static RATE: std::sync::OnceLock<std::sync::Mutex<(u64, u32)>> = std::sync::OnceLock::new();

    let now = edge_status::now_epoch();
    let key = format!("{kind}\u{1}{host}\u{1}{rule}");
    if let Ok(mut m) = SEEN
        .get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
        .lock()
    {
        if let Some(prev) = m.get(&key) {
            if now - *prev < DEDUP_SECS {
                return;
            }
        }
        if m.len() > 8192 {
            m.retain(|_, t| now - *t < DEDUP_SECS);
        }
        m.insert(key, now);
    }
    if let Ok(mut r) = RATE
        .get_or_init(|| std::sync::Mutex::new((0, 0)))
        .lock()
    {
        if r.0 != now {
            *r = (now, 0);
        }
        if r.1 >= PER_SEC_CAP {
            return;
        }
        r.1 += 1;
    }

    let mut line = String::with_capacity(256);
    line.push_str("{\"time\":\"");
    line.push_str(&edge_status::hhmmss(now));
    line.push_str("\",\"host\":\"");
    json_escape_into(host, &mut line);
    line.push_str("\",\"url\":\"");
    json_escape_into(url, &mut line);
    line.push_str("\",\"rule\":\"");
    json_escape_into(rule, &mut line);
    line.push_str("\",\"kind\":\"");
    json_escape_into(kind, &mut line);
    line.push_str("\",\"engine\":\"");
    json_escape_into(engine, &mut line);
    line.push_str("\",\"client\":\"");
    json_escape_into(client, &mut line);
    line.push_str("\"}\n");
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(PATH) {
        // 单次 write_all：多个进程并发追加时不会把两行交错在一起。
        let _ = std::io::Write::write_all(&mut f, line.as_bytes());
    }
}

fn json_escape_into(s: &str, out: &mut String) {
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
}

/// DFI 拦截命中：与 Go 侧 `Hit{Kind:"dfi", Engine:"dfi"}` 同口径。
///
/// 以前复用 `record_hit(..., "dfi")`，有两个毛病：引擎被写死成 `rust`（前端「引擎」列
/// 显示 Rust，看不出是 DFI 判的），而且 `record_hit` 只压内存环、不落
/// `/tmp/netsanitizer-block-events.jsonl`——于是「最近拦截」里那 30 条内能看到，
/// 运行日志页和事件留存里却查不到，重启即丢。
fn record_dfi_hit(state: &State, client: &str, host: &str, url: &str, rule: &str) {
    log_event("dfi", "dfi", host, url, rule, client);
    if let Ok(mut rt) = state.runtime.lock() {
        rt.push_hit(edge_status::RecentHit {
            time: edge_status::hhmmss(edge_status::now_epoch()),
            host: host.to_string(),
            url: url.to_string(),
            rule: rule.to_string(),
            client: client.to_string(),
            kind: "dfi".to_string(),
            engine: "dfi".to_string(),
        });
    }
}

fn record_hit(state: &State, client: &str, host: &str, url: &str, rule: &str, kind: &str) {
    if let Ok(mut rt) = state.runtime.lock() {
        rt.push_hit(edge_status::RecentHit {
            time: edge_status::hhmmss(edge_status::now_epoch()),
            host: host.to_string(),
            url: url.to_string(),
            rule: rule.to_string(),
            client: client.to_string(),
            kind: kind.to_string(),
            engine: "rust".to_string(),
        });
    }
}

/// 主动 DOM 防护命中：写进 `/tmp/netsanitizer-block-events.jsonl`（概览「最近拦截」的唯一数据源）
/// 并同时压进 RuntimeLog 环，保证日志页与最近拦截两处都能看到删/隐动作。
/// engine 固定 `rust-dom`、kind 固定 `dom`，前端据此出「DOM 删除/隐藏/观察」标签。
fn record_dom_hit(state: &State, client: &str, host: &str, url: &str, rule: &str) {
    log_event("dom", "rust-dom", host, url, rule, client);
    if let Ok(mut rt) = state.runtime.lock() {
        rt.push_hit(edge_status::RecentHit {
            time: edge_status::hhmmss(edge_status::now_epoch()),
            host: host.to_string(),
            url: url.to_string(),
            rule: rule.to_string(),
            client: client.to_string(),
            kind: "dom".to_string(),
            engine: "rust-dom".to_string(),
        });
    }
}

fn record_trace(
    state: &State,
    client: &str,
    proto: &str,
    host: &str,
    url: &str,
    action: &str,
    rule: &str,
    started: Instant,
    match_ms: f64,
    timing: &RequestTiming,
) {
    let total_ms = started.elapsed().as_secs_f64() * 1000.0;
    if let Ok(mut rt) = state.runtime.lock() {
        rt.total_ms.add(total_ms);
        rt.match_ms.add(match_ms);
        rt.record_latency(timing);
        rt.push_trace(edge_status::Trace {
            time: edge_status::hhmmss(edge_status::now_epoch()),
            client: client.to_string(),
            proto: proto.to_string(),
            host: host.to_string(),
            url: url.to_string(),
            action: action.to_string(),
            rule: rule.to_string(),
            total_ms,
            match_ms,
            connect_ms: timing.connect_ms,
            tls_ms: timing.tls_ms,
            ttfb_ms: timing.ttfb_ms,
            body_ms: timing.body_ms,
            rewrite_ms: timing.rewrite_ms,
            cache_hit: false,
        });
    }
}

/// 用池里的 h2 连接发一次请求。
///
/// 只接受“连接可用”的 entry（`take()` 里已做 `is_ready()` 检查），因此这里
/// 失败基本等价于对端刚好关连接；请求体已交给 hyper 无法重放，错误直接上抛
/// 并由调用方记 `err_forward`，不会静默返回空响应。
async fn pooled_h2_send(
    req: Request<Incoming>,
    host: &str,
    path: &str,
    sender: &hyper::client::conn::http2::SendRequest<ProxyBody>,
) -> Result<Response<Incoming>, BoxError> {
    let (parts, body) = req.into_parts();
    let body = body.map_err(|e| -> BoxError { Box::new(e) }).boxed();
    let mut r = Request::from_parts(parts, body);
    strip_hop_headers(r.headers_mut());
    r.headers_mut().remove(header::ACCEPT_ENCODING);
    r.headers_mut().insert(
        header::ACCEPT_ENCODING,
        HeaderValue::from_static("identity"),
    );
    let uri = format!("https://{host}{path}")
        .parse::<Uri>()
        .map_err(|e| -> BoxError { format!("uri: {e}").into() })?;
    *r.uri_mut() = uri;
    r.headers_mut().remove(header::HOST);
    *r.version_mut() = hyper::Version::HTTP_2;
    let mut s = sender.clone();
    Ok(s.send_request(r).await?)
}

/// 直通链路上的“重置/中断”是不是正常现象。
///
/// 视频预取取消、切页、对端 RST、管道关闭都会让 splice 直接返回错误，这些是
/// 流量噪声而不是故障。以前一并计入 `errors`，概览的“错误总计”会被几十条
/// 这类中断占满，真正的解析/回源故障反而看不见。
fn passthrough_error_is_benign(e: &str) -> bool {
    let l = e.to_ascii_lowercase();
    [
        "connection reset",
        "connection aborted",
        "broken pipe",
        "unexpected eof",
        "early eof",
        "connection closed",
    ]
    .iter()
    .any(|k| l.contains(k))
}

/// 统一记录直通错误：良性中断只记 `err_passthrough` + `passthrough_abort`，
/// 真失败才进 `errors`。
fn note_passthrough_error(state: &State, e: &str) {
    state.counters.err_passthrough.fetch_add(1, Ordering::Relaxed);
    if passthrough_error_is_benign(e) {
        state
            .counters
            .passthrough_abort
            .fetch_add(1, Ordering::Relaxed);
    } else {
        state.counters.errors.fetch_add(1, Ordering::Relaxed);
    }
}

async fn forward(
    req: Request<Incoming>,
    host: &str,
    path: &str,
    orig: SocketAddr,
    scheme: &'static str,
    state: &State,
    timing: &mut RequestTiming,
) -> Result<Response<ProxyBody>, BoxError> {
    let port: u16 = if scheme == "http" { 80 } else { 443 };
    // 上游连接复用：命中池则完全跳过 TCP+TLS+ALPN（正常一页几十个请求，
    // 每个都握手一次 = 每请求多 1-2 个 RTT + 一次证书校验）。
    // 只池化 https 的 h2：`SendRequest` 可 clone、可多路复用，响应体返回后
    // 连接仍可继续服务；h1 必须等响应体读完才能复用，不做池化以免串包。
    let pool_key = format!("{host}:{port}");
    if scheme == "https" {
        if let Some(entry) = state.upool.take(&pool_key, &state.counters) {
            let started = Instant::now();
            match pooled_h2_send(req, host, path, &entry.sender).await {
                Ok(resp) => {
                    state
                        .counters
                        .upstream_pool_hit
                        .fetch_add(1, Ordering::Relaxed);
                    timing.ttfb_ms = elapsed_ms(started);
                    state.upool.put(pool_key, entry);
                    return Ok(box_response(resp));
                }
                Err(e) => {
                    state
                        .counters
                        .upstream_pool_stale
                        .fetch_add(1, Ordering::Relaxed);
                    state.counters.err_forward.fetch_add(1, Ordering::Relaxed);
                    return Err(e);
                }
            }
        }
    }
    let connect_started = Instant::now();
    // 代理路径必须发 CONNECT 隧道；代理挂掉时按 upstream_fallback 回退直连，
    // 否则所有网站都会被当成“拦截”返回 502。
    let (tcp, via) = upstream::connect(
        state.proxy.as_ref(),
        state.upstream_fallback,
        orig,
        host,
        port,
    )
    .await
    .map_err(|e| -> BoxError { format!("upstream {host}:{port}: {e}").into() })?;
    if via == "proxy" {
        state.counters.upstream_proxy_ok.fetch_add(1, Ordering::Relaxed);
    }
    timing.connect_ms = elapsed_ms(connect_started);

    let (parts, body) = req.into_parts();
    let body = body.map_err(|e| -> BoxError { Box::new(e) }).boxed();
    let mut req = Request::from_parts(parts, body);
    strip_hop_headers(req.headers_mut());
    // 内容层需要读到明文 HTML/JSON；强制上游返回 identity，避免 gzip/br 无法注入。
    req.headers_mut().remove(header::ACCEPT_ENCODING);
    req.headers_mut().insert(
        header::ACCEPT_ENCODING,
        HeaderValue::from_static("identity"),
    );
    req.headers_mut().insert(
        header::HOST,
        HeaderValue::from_str(host).map_err(|e| format!("host header: {e}"))?,
    );

    if scheme == "http" {
        let upstream_started = Instant::now();
        let uri = path.parse::<Uri>().map_err(|e| format!("uri: {e}"))?;
        *req.uri_mut() = uri;
        *req.version_mut() = hyper::Version::HTTP_11;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await?;
        tokio::spawn(async move {
            if let Err(e) = conn.await {
                eprintln!("netsanitizer-edge: upstream h1: {e}");
            }
        });
        let resp = sender.send_request(req).await?;
        timing.ttfb_ms = elapsed_ms(upstream_started);
        return Ok(box_response(resp));
    }

    let server_name = ServerName::try_from(host.to_string())
        .map_err(|e| format!("sni {host}: {e}"))?;
    let tls_started = Instant::now();
    // 代理 CONNECT 成功不等于链路可用：本地代理（apex 之类）不支持 IPv6，
    // 或对某些站点直接 RST，表现是 TLS 阶段 `handshake eof`。旧逻辑只在“建连”
    // 失败时回退直连，握手阶段失败会把 502 直接甩给浏览器；这里补一次直连重试。
    // 另外握手必须带超时：劣化链路/丢包时会“TCP 通但握手不回”，无超时会让
    // 客户端一直干等到自己 20s 超时（实测 AAAA-only 站点就是这种表现）。
    let proxy_first = via == "proxy" && state.upstream_fallback && state.proxy.is_some();
    let mut tls_res: Result<tokio_rustls::client::TlsStream<TcpStream>, String> =
        match timeout(UPSTREAM_TLS_TIMEOUT, state.client.connect(server_name.clone(), tcp)).await {
            Ok(Ok(v)) => Ok(v),
            Ok(Err(e)) => Err(format!("tls {host}: {e}")),
            Err(_) => Err(format!(
                "tls {host}: handshake timeout {}s",
                UPSTREAM_TLS_TIMEOUT.as_secs()
            )),
        };
    if tls_res.is_err() && proxy_first {
        let msg = tls_res.as_ref().err().cloned().unwrap_or_default();
        state
            .counters
            .proxy_tls_fallback
            .fetch_add(1, Ordering::Relaxed);
        eprintln!("netsanitizer-edge: upstream {msg}; retry direct");
        match upstream::dial_direct_pub(orig).await {
            Ok(tcp2) => {
                tls_res = match timeout(
                    UPSTREAM_TLS_TIMEOUT,
                    state.client.connect(server_name, tcp2),
                )
                .await
                {
                    Ok(Ok(v)) => Ok(v),
                    Ok(Err(e)) => Err(format!("direct retry tls {host}: {e}")),
                    Err(_) => Err(format!(
                        "direct retry tls {host}: handshake timeout {}s",
                        UPSTREAM_TLS_TIMEOUT.as_secs()
                    )),
                };
            }
            Err(de) => tls_res = Err(format!("{msg}; direct retry {host}: {de}")),
        }
    }
    let tls = tls_res.map_err(|m| -> BoxError { m.into() })?;
    timing.tls_ms = elapsed_ms(tls_started);
    let is_h2 = tls
        .get_ref()
        .1
        .alpn_protocol()
        .map(|p| p == b"h2")
        .unwrap_or(false);
    let upstream_started = Instant::now();

    if is_h2 {
        let uri = format!("https://{host}{path}")
            .parse::<Uri>()
            .map_err(|e| format!("uri: {e}"))?;
        *req.uri_mut() = uri;
        req.headers_mut().remove(header::HOST);
        *req.version_mut() = hyper::Version::HTTP_2;
        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls)).await?;
        // 握手成功先放一份进池：后续同 host 请求直接复用，省掉 TCP+TLS。
        // `alive` 由连接任务自己维护，conn 结束后池里的副本会被判失效。
        let alive = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let alive_task = alive.clone();
        tokio::spawn(async move {
            let r = conn.await;
            alive_task.store(false, Ordering::Relaxed);
            if let Err(e) = r {
                eprintln!("netsanitizer-edge: upstream h2: {e}");
            }
        });
        state.upool.put(
            pool_key,
            PoolEntry {
                sender: sender.clone(),
                alive,
                at: Instant::now(),
            },
        );
        let resp = sender.send_request(req).await?;
        timing.ttfb_ms = elapsed_ms(upstream_started);
        Ok(box_response(resp))
    } else {
        let uri = path.parse::<Uri>().map_err(|e| format!("uri: {e}"))?;
        *req.uri_mut() = uri;
        *req.version_mut() = hyper::Version::HTTP_11;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
        tokio::spawn(async move {
            if let Err(e) = conn.await {
                eprintln!("netsanitizer-edge: upstream h1: {e}");
            }
        });
        let resp = sender.send_request(req).await?;
        timing.ttfb_ms = elapsed_ms(upstream_started);
        Ok(box_response(resp))
    }
}

fn box_response(resp: Response<Incoming>) -> Response<ProxyBody> {
    let (parts, body) = resp.into_parts();
    Response::from_parts(
        parts,
        body.map_err(|e| -> BoxError { Box::new(e) }).boxed(),
    )
}

/// 先发前缀帧、再接管上游剩余 Body 的透传 Body。
/// 用于“正文已超过可改写上限”时，把已经读到的字节和未读的流原样拼回去。
struct PrefixThenBody {
    frames: Vec<Frame<Bytes>>,
    rest: ProxyBody,
}

impl Body for PrefixThenBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if let Some(f) = self.frames.pop() {
            return std::task::Poll::Ready(Some(Ok(f)));
        }
        std::pin::Pin::new(&mut self.rest).poll_frame(cx)
    }
}

enum LimitedBody {
    Complete(Bytes),
    TooLarge(ProxyBody),
    Failed(BoxError),
}

/// 有上限地读取 Body。Content-Length 未知或 chunked 时，累计到 `max` 就停止缓冲，
/// 已读字节和剩余流原样交给客户端，避免大 JSON/HTML 把路由器内存打爆。
async fn collect_limited(mut body: ProxyBody, max: usize) -> LimitedBody {
    let mut buf: Vec<u8> = Vec::new();
    let mut carry: Vec<Frame<Bytes>> = Vec::new();
    loop {
        match body.frame().await {
            None => return LimitedBody::Complete(Bytes::from(buf)),
            Some(Err(e)) => return LimitedBody::Failed(e),
            Some(Ok(frame)) => match frame.into_data() {
                Ok(data) => {
                    if buf.len().saturating_add(data.len()) > max {
                        if !buf.is_empty() {
                            carry.push(Frame::data(Bytes::from(buf)));
                        }
                        carry.push(Frame::data(data));
                        return LimitedBody::TooLarge(
                            PrefixThenBody { frames: carry, rest: body }.boxed(),
                        );
                    }
                    buf.extend_from_slice(&data);
                }
                Err(other) => carry.push(other),
            },
        }
    }
}

/// 对可安全缓冲的响应做内容层处理：
/// - text/html：按 host 生成元素隐藏 CSS 并注入 `<style id="netsanitizer-inject">`；
/// - application/json：调用共享 `netsanitizer-engine` sidecar 的语义 rewrite。
/// 仅处理可收集且不超过上限的响应；chunked 响应也收集，已知超限时原样返回。
async fn transform_response(
    resp: Response<ProxyBody>,
    host: &str,
    state: &State,
    hit: &netsanitizer_engine::MatchResult,
    go_ctx: &GoCtx,
    go_flags: u8,
    go_strip_cookie: bool,
    timing: &mut RequestTiming,
) -> Response<ProxyBody> {
    const MAX_BODY: usize = 1536 * 1024;
    let (mut parts, body) = resp.into_parts();
    apply_response_actions(&mut parts.headers, hit, go_strip_cookie);
    if !parts.status.is_success() {
        return Response::from_parts(parts, body);
    }
    let ct = parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let is_html = ct.contains("text/html") || ct.contains("application/xhtml+xml");
    let is_json = ct.contains("application/json") || ct.contains("+json");
    let is_hls = ct.contains("mpegurl") || ct.contains("m3u8");
    if !is_html && !is_json && !is_hls {
        return Response::from_parts(parts, body);
    }
    // 内容编码：以前见到 Content-Encoding 就原样放行，结果 B 站 `/video/` 这类
    // 路径（CDN 无视 `Accept-Encoding: identity`，恒回 gzip+chunked）整页跳过净化——
    // 首页正常、视频页连助手按钮都没有，就是这里分叉的。现在改成：gzip/deflate
    // 自己解压后照常注入/净化，br/zstd 仍放行（无对应解码器，不能瞎猜）。
    let ce = parts
        .headers
        .get(header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.trim().to_ascii_lowercase());
    if let Some(enc) = ce.as_deref() {
        if !decodable_encoding(enc) {
            // br/zstd 不是「解压失败」而是「没有解码器」，不能计入失败率。
            return Response::from_parts(parts, body);
        }
    }
    let len = parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(usize::MAX);
    if len != usize::MAX && len > MAX_BODY {
        state.counters.body_oversize.fetch_add(1, Ordering::Relaxed);
        return Response::from_parts(parts, body);
    }

    let body_started = Instant::now();
    let collected = match collect_limited(body, MAX_BODY).await {
        LimitedBody::Complete(v) => v,
        LimitedBody::TooLarge(b) => {
            timing.body_ms = elapsed_ms(body_started);
            state.counters.body_oversize.fetch_add(1, Ordering::Relaxed);
            return Response::from_parts(parts, b);
        }
        LimitedBody::Failed(e) => {
            timing.body_ms = elapsed_ms(body_started);
            state.counters.errors.fetch_add(1, Ordering::Relaxed);
            eprintln!("netsanitizer-edge: response body {host}: {e}");
            return text_response(StatusCode::BAD_GATEWAY, "upstream body error");
        }
    };
    timing.body_ms = elapsed_ms(body_started);
    let rewrite_started = Instant::now();
    let mut out = collected.to_vec();
    // 解压（若上游坚持压缩）。解不出来就原样放行，绝不能把半截明文或原字节
    // 配着旧 Content-Encoding 发回去——那会直接白屏。
    let mut decoded = false;
    if let Some(enc) = ce.as_deref() {
        match decode_content(enc, &out, MAX_BODY) {
            Some(v) => {
                out = v;
                decoded = true;
                state.counters.content_decoded.fetch_add(1, Ordering::Relaxed);
            }
            None => {
                state.counters.content_decode_fail.fetch_add(1, Ordering::Relaxed);
                return Response::from_parts(
                    parts,
                    Full::new(collected)
                        .map_err(|e| -> BoxError { match e {} })
                        .boxed(),
                );
            }
        }
    }
    spawn_latent_score(state, &go_ctx.url, &out, &ct);
    let mut changed = false;
    let mut flags = go_flags;

    if let Some(socket) = state.go_action_socket.as_deref() {
        if let Some(r) = go_response_action(socket, go_ctx, &ct, parts.status.as_u16(), &out).await {
            flags = r.flags;
            if r.strip_set_cookie {
                parts.headers.remove(header::SET_COOKIE);
            }
            if let Some(new_body) = r.body {
                if new_body.len() <= MAX_BODY && new_body != out {
                    out = new_body;
                    changed = true;
                    state.counters.rewrites.fetch_add(1, Ordering::Relaxed);
                }
            } else if r.changed {
                changed = true;
            }
        }
    }

    if is_html {
        // 该站的主文档已经成功解密并拿到明文 HTML：标记为「可解密站点」，
        // 后续任何握手失败都不再学习整站直通（学习直通正是净化长期失效的元凶）。
        state.note_doc_verified(host);
    }
    if is_html && !go_page_content_off(flags) {
        // HTML 语义净化（块级特征）：不看域名、不依赖规则表，先物理删除，
        // 删了会带走正文的块退化为 display:none。这是「净化参与太少」的结构性补位：
        // CSS/选择器规则没覆盖到的广告位（角标、警示框、iframe 插屏、浮动层）由它兜底。
        if out.len() <= netsanitizer_engine::semhtml::MAX_BODY {
            let sr = netsanitizer_engine::semhtml::scan(&out, &state.semhtml);
            if sr.scanned > 0 || sr.removed > 0 || sr.hidden > 0 || !sr.skip.is_empty() {
                note_html_semantic(state, host, &go_ctx.url, &sr);
                if sr.changed && sr.body.len() <= 4 * 1024 * 1024 {
                    out = sr.body;
                    changed = true;
                    state.counters.rewrites.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        let (css, n) = state.rules.css_for(host, 96 * 1024);
        if n > 0 && !css.is_empty() {
            if let Some(v) = inject_css(&out, &css) {
                out = v;
                changed = true;
                state.counters.css_pages.fetch_add(1, Ordering::Relaxed);
                state.counters.css_injected.fetch_add(n as u64, Ordering::Relaxed);
            }
        }
        // 站点专属 CSS：Go 侧那份会被 `SanitizeCSS` 丢过一批选择器，这里再补一份，
        // 保证 B 站这类站点规则（广告位空壳、信息流广告卡）真正生效。
        let (scss, sn) = state.rules.site_css_for(host, 256 * 1024);
        if sn > 0 && !scss.is_empty() {
            if let Some(v) = inject_site_css(&out, &scss) {
                out = v;
                changed = true;
                state.counters.css_pages.fetch_add(1, Ordering::Relaxed);
                state.counters.css_injected.fetch_add(sn as u64, Ordering::Relaxed);
            }
        }
        if !go_page_js_off(flags) {
            let js = state.rules.scriptlet_js(host, 96 * 1024);
            if !js.is_empty() {
                if let Some(v) = inject_scriptlet(&out, &js) {
                    out = v;
                    changed = true;
                }
            }
            // 页面端反拦截：注入探测/上报脚本（shadow 只观察，enforce 才剔除 loader）。
            let pjs = state.page.script(host);
            if !pjs.is_empty() {
                if let Some(v) = inject_page_script(&out, &pjs) {
                    out = v;
                    changed = true;
                }
            }
            // 主动 DOM 防护：结构与样式判定，shadow 只上报 would-*，enforce 才删/隐。
            let djs = domguard::script();
            if !djs.is_empty() {
                if let Some(v) = inject_script_with_id(&out, &djs, "netsanitizer-domguard") {
                    out = v;
                    changed = true;
                }
            }
            // 页面端规则选择助手：只在被解密的主文档里注入（含 token 与快捷键）。
            let ajs = state.assistant.script();
            if !ajs.is_empty() {
                if let Some(v) = inject_script_with_id(&out, &ajs, "netsanitizer-assistant") {
                    out = v;
                    changed = true;
                }
            }
            // $webrtc 页面级阻断（Go nowebrtcJS 同口径）。
            if state.rules.webrtc_for(host) {
                if let Some(v) = inject_script_with_id(&out, NOWEBRTC_JS, "netsanitizer-webrtc") {
                    out = v;
                    changed = true;
                }
            }
            // 爱奇艺前贴跳过：只对 iqiyi / 71edge 页面注入。
            if state.iqiyi_skip && is_iqiyi_host(host) {
                if let Some(v) = inject_script_with_id(&out, IQIYI_SKIP_JS, "netsanitizer-iqiyi") {
                    out = v;
                    changed = true;
                }
            }
        }
    }
    // $jsonprune：原生按 JSONPath 剪枝，不再走 Go 动作往返。
    if is_json && !hit.json_prune.is_empty() && JSON_PRUNE_ON.load(Ordering::Relaxed) && !go_page_content_off(flags) {
        if let Some(new_body) =
            netsanitizer_engine::json_prune::prune_json_body(&out, &hit.json_prune, 512 * 1024)
        {
            if new_body.len() <= 4 * 1024 * 1024 {
                out = new_body;
                changed = true;
                state.counters.rewrites.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    if is_json && !go_page_content_off(flags) && out.len() <= 512 * 1024 {
        if let Some(socket) = state.engine_socket.as_deref() {
            let bytes_in = out.len() as u64;
            if let Some(oc) = sidecar_rewrite(socket, host, &out).await {
                // 引擎回执里的 scanned/candidates/dropped 必须记账，
                // 否则「语义过滤」永远是 Go 的 0。
                note_semantic(state, host, &go_ctx.url, &oc, bytes_in);
                if oc.changed && oc.body.len() <= MAX_BODY {
                    out = oc.body;
                    changed = true;
                    state.counters.rewrites.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }
    if is_hls && state.hls_filter && !go_page_hls_off(flags) && !hit.hls.is_empty() {
        state.counters.hls_manifests.fetch_add(1, Ordering::Relaxed);
        if state.hls_skip_live && netsanitizer_engine::hls::is_live_m3u8(&out) {
            // 直播清单不删分片：删除后客户端会卡住或反复重试。
            state.counters.hls_live_skipped.fetch_add(1, Ordering::Relaxed);
        } else {
            let (filtered, n, changed_hls) = if state.hls_skip_live {
                netsanitizer_engine::hls::filter_hls_vod(&out, &hit.hls)
            } else {
                netsanitizer_engine::hls::filter_hls(&out, &hit.hls)
            };
            if changed_hls {
                out = filtered;
                changed = true;
                state.counters.rewrites.fetch_add(n as u64, Ordering::Relaxed);
                state.counters.hls_segments_removed.fetch_add(n as u64, Ordering::Relaxed);
            }
        }
    }

    timing.rewrite_ms = elapsed_ms(rewrite_started);

    if !changed && !decoded {
        return Response::from_parts(
            parts,
            Full::new(collected).map_err(|e| -> BoxError { match e {} }).boxed(),
        );
    }
    parts.headers.remove(header::CONTENT_LENGTH);
    parts.headers.remove(header::CONTENT_ENCODING);
    parts.headers.remove(header::TRANSFER_ENCODING);
    if let Ok(v) = HeaderValue::from_str(&out.len().to_string()) {
        parts.headers.insert(header::CONTENT_LENGTH, v);
    }
    let body = Full::new(Bytes::from(out))
        .map_err(|e| -> BoxError { match e {} })
        .boxed();
    Response::from_parts(parts, body)
}

/// 该 `Content-Encoding` 是否由我们自己解压。
///
/// 认 gzip/deflate/br：Chrome、Firefox 的 `Accept-Encoding` 都带 br，而 B 站这类
/// CDN 即便收到 `identity` 也会回压缩体（HTTP/3 上尤其常见）。以前 br 直接放行，
/// 结果是「H3 打开时整页不净化」——助手按钮消失、内置 CSS 隐藏不生效、首页广告位
/// 残留「加载失败」黑块，全是这一条造成。zstd 仍无解码器，保持原样放行。
fn decodable_encoding(enc: &str) -> bool {
    matches!(
        enc.trim().to_ascii_lowercase().as_str(),
        "gzip" | "x-gzip" | "deflate" | "br"
    )
}

/// 按 `Content-Encoding` 解压，`cap` 是解压后允许的最大字节数（防解压炸弹）。
/// 失败返回 `None`，调用方应原样放行原始字节。
fn decode_content(enc: &str, data: &[u8], cap: usize) -> Option<Vec<u8>> {
    use std::io::Read;
    let enc = enc.trim().to_ascii_lowercase();
    let mut out: Vec<u8> = Vec::with_capacity(data.len().saturating_mul(4).min(cap));
    match enc.as_str() {
        "gzip" | "x-gzip" => {
            let mut d = flate2::read::GzDecoder::new(data);
            let mut lim = (&mut d).take(cap as u64);
            lim.read_to_end(&mut out).ok()?;
        }
        "deflate" => {
            // 线上有两种 deflate：带 zlib 头（RFC1950）与裸 deflate（RFC1951）。
            // 先按 zlib 试，失败再按裸流重来，不能只看第一个字节猜。
            let mut d = flate2::read::ZlibDecoder::new(data);
            let ok = (&mut d).take(cap as u64).read_to_end(&mut out).is_ok();
            if !ok {
                out.clear();
                let mut d2 = flate2::read::DeflateDecoder::new(data);
                (&mut d2).take(cap as u64).read_to_end(&mut out).ok()?;
            }
        }
        "br" => {
            // brotli：纯解码，失败按原样放行（调用方负责，不要把半截明文发回去）。
            let mut d = brotli_decompressor::Decompressor::new(data, 4096);
            (&mut d).take(cap as u64).read_to_end(&mut out).ok()?;
        }
        _ => return None,
    }
    if out.is_empty() {
        return None;
    }
    Some(out)
}

async fn transform_h3(
    mut resp: Response<()>,
    data: Bytes,
    host: &str,
    state: &State,
    hit: &netsanitizer_engine::MatchResult,
    go_ctx: &GoCtx,
    go_flags: u8,
    go_strip_cookie: bool,
    timing: &mut RequestTiming,
) -> (Response<()>, Bytes) {
    apply_response_actions(resp.headers_mut(), hit, go_strip_cookie);
    if !resp.status().is_success() {
        return (resp, data);
    }
    let ct = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let is_html = ct.contains("text/html") || ct.contains("application/xhtml+xml");
    let is_json = ct.contains("application/json") || ct.contains("+json");
    let is_hls = ct.contains("mpegurl") || ct.contains("m3u8");
    if !is_html && !is_json && !is_hls {
        return (resp, data);
    }
    // 同 transform_response：gzip/deflate 自己解压，br/zstd 原样放行。
    let ce = resp
        .headers()
        .get(header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.trim().to_ascii_lowercase());
    let mut decoded = false;
    let mut data = data;
    if let Some(enc) = ce.as_deref() {
        if !decodable_encoding(enc) {
            // br/zstd：没有解码器，静默放行，不计失败。
            return (resp, data);
        }
        match decode_content(enc, &data, 1536 * 1024) {
            Some(v) => {
                data = Bytes::from(v);
                decoded = true;
                state.counters.content_decoded.fetch_add(1, Ordering::Relaxed);
            }
            None => {
                state.counters.content_decode_fail.fetch_add(1, Ordering::Relaxed);
                return (resp, data);
            }
        }
    }
    let rewrite_started = Instant::now();
    let mut out = data.to_vec();
    spawn_latent_score(state, &go_ctx.url, &out, &ct);
    let mut changed = false;
    let mut flags = go_flags;

    if let Some(socket) = state.go_action_socket.as_deref() {
        if let Some(r) = go_response_action(socket, go_ctx, &ct, resp.status().as_u16(), &out).await {
            flags = r.flags;
            if r.strip_set_cookie {
                resp.headers_mut().remove(header::SET_COOKIE);
            }
            if let Some(new_body) = r.body {
                if new_body.len() <= 1536 * 1024 && new_body != out {
                    out = new_body;
                    changed = true;
                    state.counters.rewrites.fetch_add(1, Ordering::Relaxed);
                }
            } else if r.changed {
                changed = true;
            }
        }
    }

    if is_html {
        // 该站的主文档已经成功解密并拿到明文 HTML：标记为「可解密站点」，
        // 后续任何握手失败都不再学习整站直通（学习直通正是净化长期失效的元凶）。
        state.note_doc_verified(host);
    }
    if is_html && !go_page_content_off(flags) {
        // HTML 语义净化（块级特征）：不看域名、不依赖规则表，先物理删除，
        // 删了会带走正文的块退化为 display:none。这是「净化参与太少」的结构性补位：
        // CSS/选择器规则没覆盖到的广告位（角标、警示框、iframe 插屏、浮动层）由它兜底。
        if out.len() <= netsanitizer_engine::semhtml::MAX_BODY {
            let sr = netsanitizer_engine::semhtml::scan(&out, &state.semhtml);
            if sr.scanned > 0 || sr.removed > 0 || sr.hidden > 0 || !sr.skip.is_empty() {
                note_html_semantic(state, host, &go_ctx.url, &sr);
                if sr.changed && sr.body.len() <= 4 * 1024 * 1024 {
                    out = sr.body;
                    changed = true;
                    state.counters.rewrites.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        let (css, n) = state.rules.css_for(host, 96 * 1024);
        if n > 0 && !css.is_empty() {
            if let Some(v) = inject_css(&out, &css) {
                out = v;
                changed = true;
                state.counters.css_pages.fetch_add(1, Ordering::Relaxed);
                state.counters.css_injected.fetch_add(n as u64, Ordering::Relaxed);
            }
        }
        // 站点专属 CSS：Go 侧那份会被 `SanitizeCSS` 丢过一批选择器，这里再补一份，
        // 保证 B 站这类站点规则（广告位空壳、信息流广告卡）真正生效。
        let (scss, sn) = state.rules.site_css_for(host, 256 * 1024);
        if sn > 0 && !scss.is_empty() {
            if let Some(v) = inject_site_css(&out, &scss) {
                out = v;
                changed = true;
                state.counters.css_pages.fetch_add(1, Ordering::Relaxed);
                state.counters.css_injected.fetch_add(sn as u64, Ordering::Relaxed);
            }
        }
        if !go_page_js_off(flags) {
            let js = state.rules.scriptlet_js(host, 96 * 1024);
            if !js.is_empty() {
                if let Some(v) = inject_scriptlet(&out, &js) {
                    out = v;
                    changed = true;
                }
            }
            // 页面端反拦截：注入探测/上报脚本（shadow 只观察，enforce 才剔除 loader）。
            let pjs = state.page.script(host);
            if !pjs.is_empty() {
                if let Some(v) = inject_page_script(&out, &pjs) {
                    out = v;
                    changed = true;
                }
            }
            // 主动 DOM 防护：结构与样式判定，shadow 只上报 would-*，enforce 才删/隐。
            let djs = domguard::script();
            if !djs.is_empty() {
                if let Some(v) = inject_script_with_id(&out, &djs, "netsanitizer-domguard") {
                    out = v;
                    changed = true;
                }
            }
            // 页面端规则选择助手：只在被解密的主文档里注入（含 token 与快捷键）。
            let ajs = state.assistant.script();
            if !ajs.is_empty() {
                if let Some(v) = inject_script_with_id(&out, &ajs, "netsanitizer-assistant") {
                    out = v;
                    changed = true;
                }
            }
            // $webrtc 页面级阻断（Go nowebrtcJS 同口径）。
            if state.rules.webrtc_for(host) {
                if let Some(v) = inject_script_with_id(&out, NOWEBRTC_JS, "netsanitizer-webrtc") {
                    out = v;
                    changed = true;
                }
            }
            // 爱奇艺前贴跳过：只对 iqiyi / 71edge 页面注入。
            if state.iqiyi_skip && is_iqiyi_host(host) {
                if let Some(v) = inject_script_with_id(&out, IQIYI_SKIP_JS, "netsanitizer-iqiyi") {
                    out = v;
                    changed = true;
                }
            }
        }
    }
    // $jsonprune：原生按 JSONPath 剪枝，不再走 Go 动作往返。
    if is_json && !hit.json_prune.is_empty() && JSON_PRUNE_ON.load(Ordering::Relaxed) && !go_page_content_off(flags) {
        if let Some(new_body) =
            netsanitizer_engine::json_prune::prune_json_body(&out, &hit.json_prune, 512 * 1024)
        {
            if new_body.len() <= 4 * 1024 * 1024 {
                out = new_body;
                changed = true;
                state.counters.rewrites.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    if is_json && !go_page_content_off(flags) && out.len() <= 512 * 1024 {
        if let Some(socket) = state.engine_socket.as_deref() {
            let bytes_in = out.len() as u64;
            if let Some(oc) = sidecar_rewrite(socket, host, &out).await {
                note_semantic(state, host, &go_ctx.url, &oc, bytes_in);
                if oc.changed && oc.body.len() <= 1536 * 1024 {
                    out = oc.body;
                    changed = true;
                    state.counters.rewrites.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }
    if is_hls && state.hls_filter && !go_page_hls_off(flags) && !hit.hls.is_empty() {
        state.counters.hls_manifests.fetch_add(1, Ordering::Relaxed);
        if state.hls_skip_live && netsanitizer_engine::hls::is_live_m3u8(&out) {
            // 直播清单不删分片：删除后客户端会卡住或反复重试。
            state.counters.hls_live_skipped.fetch_add(1, Ordering::Relaxed);
        } else {
            let (filtered, n, changed_hls) = if state.hls_skip_live {
                netsanitizer_engine::hls::filter_hls_vod(&out, &hit.hls)
            } else {
                netsanitizer_engine::hls::filter_hls(&out, &hit.hls)
            };
            if changed_hls {
                out = filtered;
                changed = true;
                state.counters.rewrites.fetch_add(n as u64, Ordering::Relaxed);
                state.counters.hls_segments_removed.fetch_add(n as u64, Ordering::Relaxed);
            }
        }
    }
    timing.rewrite_ms = elapsed_ms(rewrite_started);
    if !changed && !decoded {
        return (resp, data);
    }
    resp.headers_mut().remove(header::CONTENT_LENGTH);
    resp.headers_mut().remove(header::CONTENT_ENCODING);
    if let Ok(v) = HeaderValue::from_str(&out.len().to_string()) {
        resp.headers_mut().insert(header::CONTENT_LENGTH, v);
    }
    (resp, Bytes::from(out))
}

/// 字节子串查找（大小写敏感）。按字节扫而不是先转 String：
/// GBK/Shift-JIS 这类多字节编码的中文不会出现 0x3C('<') 高位混淆——
/// 双字节序列的两个字节都 >= 0x81，不会和 ASCII 标签首字节撞车，所以按字节
/// 找 `</head>` / `</body>` 是安全的。
fn find_bytes(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// 字节子串查找（ASCII 大小写无关）。
fn find_bytes_ci(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    let first = needle[0].to_ascii_lowercase();
    let mut i = 0;
    while i + needle.len() <= hay.len() {
        if hay[i].to_ascii_lowercase() == first
            && hay[i..i + needle.len()]
                .iter()
                .zip(needle)
                .all(|(a, b)| a.to_ascii_lowercase() == b.to_ascii_lowercase())
        {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// 逆向字节子串查找（ASCII 大小写无关）。
fn rfind_bytes_ci(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    let mut i = hay.len() - needle.len();
    loop {
        if hay[i..i + needle.len()]
            .iter()
            .zip(needle)
            .all(|(a, b)| a.to_ascii_lowercase() == b.to_ascii_lowercase())
        {
            return Some(i);
        }
        if i == 0 {
            return None;
        }
        i -= 1;
    }
}

/// 页面不是合法 UTF-8（GBK、Shift-JIS、Big5、EUC-KR 等）时，注入片段必须降级成纯 ASCII：
/// ASCII 在这些编码里的字节完全一致，所以既不会把页面搞乱码，也不用为每种编码带一张转码表。
fn needs_ascii_snippet(html: &[u8]) -> bool {
    std::str::from_utf8(html).is_err()
}

/// JS 片段里的非 ASCII 字符转成 `\uXXXX` 转义（BMP 之外的字符拆成代理对）。
/// 转义写在字符串字面量、正则里语义不变，产出的字节却是纯 ASCII。
fn escape_js_snippet(s: &str) -> Cow<'_, str> {
    if s.is_ascii() {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 16);
    let mut buf = [0u16; 2];
    for ch in s.chars() {
        if ch.is_ascii() {
            out.push(ch);
        } else {
            for unit in ch.encode_utf16(&mut buf) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    Cow::Owned(out)
}

/// CSS 片段里的非 ASCII 字符转成 `\XXXX ` 十六进制转义（后面的空格是转义终止符，会被吃掉），
/// 选择器里的中文类名、`content:"中文"` 都能这样保持纯 ASCII。
fn escape_css_snippet(s: &str) -> Cow<'_, str> {
    if s.is_ascii() {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 16);
    for ch in s.chars() {
        if ch.is_ascii() {
            out.push(ch);
        } else {
            out.push('\\');
            out.push_str(&format!("{:x}", ch as u32));
            out.push(' ');
        }
    }
    Cow::Owned(out)
}

/// 把注入标签切成源页面可安全承载的字节。片段已在前面按页面编码降级成 ASCII，
/// 这里只做最后一道闸：万一还残留非 ASCII，就宁可少注入也不能毁页面。
fn injection_tag_bytes(tag: &str, html: &[u8]) -> Option<Vec<u8>> {
    if !tag.is_ascii() && std::str::from_utf8(html).is_err() {
        return None;
    }
    Some(tag.as_bytes().to_vec())
}

/// 在 `</head>`（找不到则最后一个 `</body>`，再找不到就追加到尾部）前插入标签。
fn insert_tag(html: &[u8], tag: &[u8]) -> Vec<u8> {
    let pos = find_bytes_ci(html, b"</head>")
        .or_else(|| rfind_bytes_ci(html, b"</body>"))
        .unwrap_or(html.len());
    let mut out = Vec::with_capacity(html.len() + tag.len());
    out.extend_from_slice(&html[..pos]);
    out.extend_from_slice(tag);
    out.extend_from_slice(&html[pos..]);
    out
}

fn inject_css(html: &[u8], css: &str) -> Option<Vec<u8>> {
    if css.is_empty()
        || find_bytes(html, b"id=\"netsanitizer-inject\"").is_some()
        || find_bytes(html, b"id='netsanitizer-inject'").is_some()
    {
        return None;
    }
    let css = if needs_ascii_snippet(html) {
        escape_css_snippet(css)
    } else {
        Cow::Borrowed(css)
    };
    let tag = injection_tag_bytes(&format!("<style id=\"netsanitizer-inject\">{css}</style>"), html)?;
    Some(insert_tag(html, &tag))
}

/// 站点专属 CSS 注入：独立 id（`netsanitizer-site`）。
///
/// 不能复用 `netsanitizer-inject`：Go 侧改写主文档时会先注入同名 style，并把它自己的
/// CSS 过一遍 `SanitizeCSS`（无广告 token 的选择器会被丢弃）。边缘再用同 id 就会被
/// 「已注入过」判断挡掉，于是 B 站这类站点规则永远到不了页面。独立 id + 独立生成
/// 保证站点规则一定落地。
fn inject_site_css(html: &[u8], css: &str) -> Option<Vec<u8>> {
    if css.is_empty()
        || find_bytes(html, b"id=\"netsanitizer-site\"").is_some()
        || find_bytes(html, b"id='netsanitizer-site'").is_some()
    {
        return None;
    }
    let css = if needs_ascii_snippet(html) {
        escape_css_snippet(css)
    } else {
        Cow::Borrowed(css)
    };
    let tag = injection_tag_bytes(&format!("<style id=\"netsanitizer-site\">{css}</style>"), html)?;
    Some(insert_tag(html, &tag))
}

fn inject_scriptlet(html: &[u8], js: &str) -> Option<Vec<u8>> {
    inject_script_with_id(html, js, "netsanitizer-scriptlet")
}

/// 页面端 pageguard 脚本：独立 id，避免被 scriptlet 注入的“已存在”判断挡掉。
fn inject_page_script(html: &[u8], js: &str) -> Option<Vec<u8>> {
    inject_script_with_id(html, js, "netsanitizer-page")
}

/// 通用脚本注入：按 id 去重，插在 `</head>` 前（没有 head 就退到 `</body>`）。
fn inject_script_with_id(html: &[u8], js: &str, id: &str) -> Option<Vec<u8>> {
    let js = js.trim();
    if js.is_empty() || id.is_empty() {
        return None;
    }
    let marker_dq = format!("id=\"{id}\"");
    let marker_sq = format!("id='{id}'");
    if find_bytes(html, marker_dq.as_bytes()).is_some()
        || find_bytes(html, marker_sq.as_bytes()).is_some()
    {
        return None;
    }
    let js = if needs_ascii_snippet(html) {
        escape_js_snippet(js)
    } else {
        Cow::Borrowed(js)
    };
    let tag = injection_tag_bytes(
        &format!(
            "<script id=\"{id}\">{}</script>",
            js.replace("</script", "<\\/script")
        ),
        html,
    )?;
    Some(insert_tag(html, &tag))
}

fn is_iqiyi_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    h == "iqiyi.com"
        || h.ends_with(".iqiyi.com")
        || h == "71edge.com"
        || h.ends_with(".71edge.com")
}

/// $webrtc：直接替换 RTCPeerConnection，交给页面报错而不是泄露本机地址。
const NOWEBRTC_JS: &str = r#"(function(){try{var n=window.RTCPeerConnection||window.webkitRTCPeerConnection;if(!n)return;var b=function(){throw new Error("netsanitizer: webrtc disabled")};window.RTCPeerConnection=b;window.webkitRTCPeerConnection=b;}catch(e){}})();"#;

/// 爱奇艺前贴：盯住广告 <video> 无视倒计时推到结尾，让播放器收到 ended 继续正片。
/// 广告素材实际可能来自 `*.inter.71edge.com`，也可能来自 `pcw-data.video.iqiyi.com`
/// 或 `data.video.iqiyi.com` 的 `/videos/other/`（与正片同域不同路径），因此按
/// 「路径含 /videos/other/ 且主机属于爱奇艺/71edge 家族」识别，不能只认 inter.71edge.com。
const IQIYI_SKIP_JS: &str = r#"(function(){if(window.__akIQSkip)return;window.__akIQSkip=1;var AD='/videos/other/';var n=0,adUI=0;function isAd(s){try{if(!s||s.indexOf(AD)<0)return false;return s.indexOf('iqiyi.com')>=0||s.indexOf('71edge.com')>=0}catch(e){return false}}function byURL(v){try{return isAd(v.currentSrc||v.src||'')}catch(e){return false}}function byUI(v){try{var d=v.duration;return adUI&&/^blob:/.test(v.currentSrc||v.src||'')&&d>4&&d<200}catch(e){return false}}function seek(v){try{var d=v.duration;if(!d||!isFinite(d)||d<2)return;if(v.currentTime<d-1.2){v.currentTime=d-0.8;try{v.play()}catch(e){}}}catch(e){}}function tick(){try{if((n++%4)===0){try{var t=document.body?document.body.textContent:'';adUI=t&&t.indexOf('秒后可跳过广告')>=0?1:0}catch(e){}}var vs=document.querySelectorAll('video');for(var i=0;i<vs.length;i++){var v=vs[i];if(!(byURL(v)||byUI(v)))continue;seek(v)}}catch(e){}}setInterval(tick,400);document.addEventListener('DOMContentLoaded',tick,true);if(document.body)tick();else document.addEventListener('DOMContentLoaded',tick,false)})();"#;

struct GoCtx {
    host: String,
    url: String,
    method: String,
    dest: String,
    referer: String,
    page_host: String,
    sec_site: String,
}

#[derive(Default)]
struct GoReqResult {
    url: String,
    cookie: String,
    strip_cookie: bool,
    flags: u8,
    changed: bool,
}

#[derive(Default)]
struct GoRespResult {
    body: Option<Vec<u8>>,
    flags: u8,
    strip_set_cookie: bool,
    changed: bool,
}

async fn go_action_call(
    socket: &str,
    req: serde_json::Value,
    timeout: Duration,
) -> Option<serde_json::Value> {
    let mut conn = tokio::time::timeout(Duration::from_millis(120), UnixStream::connect(socket))
        .await
        .ok()?
        .ok()?;
    let payload = serde_json::to_vec(&req).ok()?;
    conn.write_all(&(payload.len() as u32).to_be_bytes()).await.ok()?;
    conn.write_all(&payload).await.ok()?;
    let mut hdr = [0u8; 4];
    tokio::time::timeout(timeout, conn.read_exact(&mut hdr))
        .await
        .ok()?
        .ok()?;
    let len = u32::from_be_bytes(hdr) as usize;
    if len == 0 || len > 8 * 1024 * 1024 {
        return None;
    }
    let mut buf = vec![0u8; len];
    tokio::time::timeout(timeout, conn.read_exact(&mut buf))
        .await
        .ok()?
        .ok()?;
    let v: serde_json::Value = serde_json::from_slice(&buf).ok()?;
    if !v.get("ok").and_then(|x| x.as_bool()).unwrap_or(false) {
        return None;
    }
    Some(v)
}

/// 页面事件/cross 账本由 Go 持有：Rust 只把事件异步转给 Go 动作 socket，
/// 用独立线程做阻塞 Unix socket 调用，避免拖慢页面事件响应。
fn spawn_go_signal(socket: Option<&str>, payload: serde_json::Value) {
    let Some(socket) = socket else { return };
    let socket = socket.to_string();
    std::thread::spawn(move || {
        #[cfg(unix)]
        {
            use std::io::{Read, Write};
            use std::os::unix::net::UnixStream;
            let payload = match serde_json::to_vec(&payload) {
                Ok(v) => v,
                Err(_) => return,
            };
            let Ok(mut conn) = UnixStream::connect(&socket) else { return };
            let _ = conn.set_write_timeout(Some(Duration::from_millis(300)));
            let _ = conn.set_read_timeout(Some(Duration::from_millis(400)));
            if conn.write_all(&(payload.len() as u32).to_be_bytes()).is_err() {
                return;
            }
            if conn.write_all(&payload).is_err() {
                return;
            }
            let mut hdr = [0u8; 4];
            let _ = conn.read_exact(&mut hdr);
        }
        #[cfg(not(unix))]
        {
            let _ = (socket, payload);
        }
    });
}

/// latent 影子打分只对“有文本结构”的响应做，与 Go isLatentContentType 同口径。
fn latent_content_type(ct: &str) -> bool {
    let ct = ct.trim().to_ascii_lowercase();
    if ct.is_empty() {
        return false;
    }
    ct.contains("text/html")
        || ct.contains("application/json")
        || ct.contains("text/json")
        || ct.contains("javascript")
        || ct.contains("ecmascript")
        || ct.starts_with("text/plain")
}

fn url_host_path(raw: &str) -> (String, String) {
    let lower = raw.trim().to_ascii_lowercase();
    let rest = match lower.find("://") {
        Some(p) => &lower[p + 3..],
        None => lower.as_str(),
    };
    let (authority, tail) = match rest.find('/') {
        Some(p) => (&rest[..p], &rest[p..]),
        None => (rest, "/"),
    };
    let host = authority.split('@').next_back().unwrap_or(authority).to_string();
    let path = match tail.find('?') {
        Some(p) => tail[..p].to_string(),
        None => tail.to_string(),
    };
    (host, path)
}

/// 在独立线程里跑影子打分：不占响应关键路径，也不改变任何拦截决定。
fn spawn_latent_score(state: &State, raw_url: &str, body: &[u8], ct: &str) {
    if !state.latent_on || !latent_content_type(ct) || body.len() < 64 {
        return;
    }
    state.latent_pages.fetch_add(1, Ordering::Relaxed);
    let store = state.latent;
    let candidates = state.latent_candidates.clone();
    let recent = state.latent_recent.clone();
    let mode = state.latent_mode.clone();
    let threshold = state.latent_threshold;
    let socket = state.go_action_socket.clone();
    let url = raw_url.to_string();
    let sample: Vec<u8> = body[..body.len().min(256 * 1024)].to_vec();
    std::thread::spawn(move || {
        let score = store.score(&url, &sample);
        if score.score < threshold {
            return;
        }
        let (host, path) = url_host_path(&url);
        if !store.should_report(&host, &path) {
            return;
        }
        candidates.fetch_add(1, Ordering::Relaxed);
        {
            let mut v = recent.lock().unwrap();
            v.push_back(serde_json::json!({
                "host": host.clone(),
                "path": path,
                "score": (score.score * 1000.0).round() / 1000.0,
                "model": score.model.clone(),
                "mode": mode.clone(),
            }));
            while v.len() > 8 {
                v.pop_front();
            }
        }
        // 与 Go noteLatent 同口径：shadow 只观察，focus/enforce 才把证据交给
        // 页面风险与 cross 账本（cross 账本在 Go 侧，通过动作 socket 上报）。
        if mode == "shadow" {
            return;
        }
        let detail = format!(
            "score={:.3} model={}{}",
            score.score,
            score.model,
            if score.reasons.is_empty() {
                String::new()
            } else {
                format!(" reasons={}", score.reasons.join(","))
            }
        );
        spawn_go_signal(
            socket.as_deref(),
            serde_json::json!({
                "cmd": "latent",
                "host": host,
                "latent_score": score.score,
                "latent_mode": mode,
                "latent_model": score.model,
                "latent_note": detail,
            }),
        );
    });
}

fn notify_go_page_signal(state: &State, ev: &pageguard::Event) {    spawn_go_signal(
        state.go_action_socket.as_deref(),
        serde_json::json!({
            "cmd": "page",
            "host": ev.host,
            "page_type": ev.typ,
            "page_kind": ev.kind,
            "page_detail": ev.detail,
        }),
    );
}

/// 读取 Go 边缘状态文档里的实时计数 `(total_urls, block)`。
///
/// Go 的 action socket `status` 只回 rules/requests 这类静态信息，实时 URL 计数
/// 只存在于它的状态文档里。Rust 主边缘把大量连接按 fd 委派给 Go 解密，
/// 那部分的内容层阻断记在 Go 上，不读这里就永远是 0。
fn go_live_counters(path: &str) -> Option<(u64, u64)> {
    let raw = std::fs::read(path).ok()?;
    let v: serde_json::Value = serde_json::from_slice(&raw).ok()?;
    let total = v.get("total_urls").and_then(serde_json::Value::as_u64)?;
    let block = v
        .get("block")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    Some((total, block))
}

async fn go_action_status(socket: &str) -> serde_json::Value {    match go_action_call(
        socket,
        serde_json::json!({"cmd":"status"}),
        Duration::from_millis(180),
    )
    .await
    {
        Some(v) => v,
        None => serde_json::json!({"ready":false,"socket":socket}),
    }
}

async fn go_request_action(
    socket: &str,
    ctx: &GoCtx,
    cookie: &str,
) -> Option<GoReqResult> {
    let v = go_action_call(
        socket,
        serde_json::json!({
            "cmd": "request",
            "host": ctx.host,
            "url": ctx.url,
            "method": ctx.method,
            "dest": ctx.dest,
            "referer": ctx.referer,
            "page_host": ctx.page_host,
            "sec_fetch_site": ctx.sec_site,
            "cookie": cookie,
        }),
        Duration::from_millis(300),
    )
    .await?;
    Some(GoReqResult {
        url: v.get("url").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        cookie: v.get("cookie").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        strip_cookie: v.get("strip_cookie").and_then(|x| x.as_bool()).unwrap_or(false),
        flags: v.get("flags").and_then(|x| x.as_u64()).unwrap_or(0) as u8,
        changed: v.get("changed").and_then(|x| x.as_bool()).unwrap_or(false),
    })
}

async fn go_response_action(
    socket: &str,
    ctx: &GoCtx,
    content_type: &str,
    status: u16,
    body: &[u8],
) -> Option<GoRespResult> {
    if body.len() > 1536 * 1024 {
        return None;
    }
    // 正文不是合法 UTF-8（GBK/Shift-JIS 页面）时不能塞进 JSON 字符串：
    // serde 会把每个非法字节写成 U+FFFD，整页中文就废了。走 base64 二进制通道。
    let utf8_body = std::str::from_utf8(body).ok();
    let mut payload = serde_json::json!({
        "cmd": "response",
        "host": ctx.host,
        "url": ctx.url,
        "method": ctx.method,
        "dest": ctx.dest,
        "referer": ctx.referer,
        "page_host": ctx.page_host,
        "sec_fetch_site": ctx.sec_site,
        "content_type": content_type,
        "status": status,
        // 页面端脚本由 Rust 注入：告知 Go 不要再追加选择助手/WebRTC，
        // 避免同页两份脚本（Go 的 token 会让页面保存规则 403）。
        "via_rust": true,
    });
    match utf8_body {
        Some(text) => payload["body"] = serde_json::Value::String(text.to_string()),
        None => {
            payload["body"] = serde_json::Value::String(String::new());
            payload["body_b64"] = serde_json::Value::String(
                base64::engine::general_purpose::STANDARD.encode(body),
            );
        }
    }
    let v = go_action_call(socket, payload, Duration::from_millis(600)).await?;
    let changed = v.get("changed").and_then(|x| x.as_bool()).unwrap_or(false);    let body_out = v
        .get("body_b64")
        .and_then(|x| x.as_str())
        .filter(|x| !x.is_empty())
        .and_then(|x| base64::engine::general_purpose::STANDARD.decode(x).ok())
        .or_else(|| {
            v.get("body")
                .and_then(|x| x.as_str())
                .filter(|x| !x.is_empty())
                .map(|x| x.as_bytes().to_vec())
        });
    let out = if changed { body_out } else { None };
    Some(GoRespResult {
        body: out,
        flags: v.get("flags").and_then(|x| x.as_u64()).unwrap_or(0) as u8,
        strip_set_cookie: v.get("strip_set_cookie").and_then(|x| x.as_bool()).unwrap_or(false),
        changed,
    })
}

fn go_page_content_off(flags: u8) -> bool { flags & 2 != 0 }
fn go_page_js_off(flags: u8) -> bool { flags & 8 != 0 }
fn go_page_hls_off(flags: u8) -> bool { flags & 64 != 0 }

/// 语义引擎一次 rewrite 的完整回执。
///
/// 历史上只取 `body` 就丢掉 `scanned/candidates/dropped/max_score`，导致
/// 引擎调了多少次、扫了多少页、删了多少节点全都不可观测，概览只能读到
/// Go 侧的 0。这里把回执整份带回来，由调用方记账。
struct SemOutcome {
    body: Vec<u8>,
    changed: bool,
    scanned: u64,
    candidates: u64,
    dropped: u64,
    max_score: f64,
    skip: bool,
    /// 语义判定的顶层原因（删除节点名/规则名），用于「最近拦截」的规则列。
    reason: String,
}

async fn sidecar_rewrite(socket: &str, host: &str, body: &[u8]) -> Option<SemOutcome> {
    let mut conn = tokio::time::timeout(Duration::from_millis(250), UnixStream::connect(socket))
        .await
        .ok()?
        .ok()?;
    let req = serde_json::json!({
        "id": 1,
        "cmd": "rewrite",
        "host": host,
        "body": String::from_utf8_lossy(body),
    });
    let payload = serde_json::to_vec(&req).ok()?;
    if payload.len() > 4 * 1024 * 1024 {
        return None;
    }
    // netsanitizer-engine serve 默认按行读；先发 ipc 握手切到二进制帧，否则
    // 服务端会一直等换行，客户端只能读到 300ms 超时。
    conn.write_all(b"{\"cmd\":\"ipc\",\"binary\":true}\n").await.ok()?;
    conn.flush().await.ok()?;
    let mut ack = Vec::with_capacity(64);
    loop {
        if ack.len() > 512 {
            return None;
        }
        let b = tokio::time::timeout(Duration::from_millis(300), conn.read_u8())
            .await
            .ok()?
            .ok()?;
        ack.push(b);
        if b == b'\n' {
            break;
        }
    }
    let ack: serde_json::Value = serde_json::from_slice(&ack).ok()?;
    if !ack.get("ok").and_then(|x| x.as_bool()).unwrap_or(false) {
        return None;
    }
    conn.write_all(&(payload.len() as u32).to_be_bytes()).await.ok()?;
    conn.write_all(&payload).await.ok()?;
    let mut hdr = [0u8; 4];
    tokio::time::timeout(Duration::from_millis(300), conn.read_exact(&mut hdr))
        .await
        .ok()?
        .ok()?;
    let len = u32::from_be_bytes(hdr) as usize;
    if len == 0 || len > 4 * 1024 * 1024 {
        return None;
    }
    let mut buf = vec![0u8; len];
    tokio::time::timeout(Duration::from_millis(300), conn.read_exact(&mut buf))
        .await
        .ok()?
        .ok()?;
    let v: serde_json::Value = serde_json::from_slice(&buf).ok()?;
    // serve 的响应是 {id, ok, result:{changed,body,...}}；兼容旧的扁平格式。
    let result = v.get("result").unwrap_or(&v);
    let num = |k: &str| result.get(k).and_then(|x| x.as_u64()).unwrap_or(0);
    let changed = result
        .get("changed")
        .and_then(|x| x.as_bool())
        .unwrap_or(false);
    let top_path = result
        .get("top_path")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    // 顶层原因优先用 top_path（删除的字段路径），没有就退到 top_reasons 首项。
    let mut reason = top_path.clone();
    if reason.is_empty() {
        if let Some(arr) = result.get("top_reasons").and_then(|x| x.as_array()) {
            if let Some(first) = arr.first().and_then(|x| x.as_str()) {
                reason = first.to_string();
            }
        }
    }
    // `skip` 由引擎给出（例如语义关闭/路径被排除/内容不像广告 JSON）。
    let skip = result
        .get("skip")
        .map(|x| x.as_bool().unwrap_or_else(|| x.as_str().map(|s| !s.is_empty()).unwrap_or(false)))
        .unwrap_or(false);
    // `candidates` 在引擎回执里是数组（Candidate 列表），不是数字，按长度计。
    let candidates = result
        .get("candidates")
        .map(|x| {
            x.as_u64()
                .or_else(|| x.as_array().map(|a| a.len() as u64))
                .unwrap_or(0)
        })
        .unwrap_or(0);
    let out_body = if changed {
        result.get("body").and_then(|x| x.as_str()).unwrap_or("").as_bytes().to_vec()
    } else {
        Vec::new()
    };
    if changed && out_body.is_empty() {
        // 引擎说改了却给空 body：按未改动处理，绝不把空响应写回客户端。
        return Some(SemOutcome {
            body: Vec::new(),
            changed: false,
            scanned: num("scanned"),
            candidates,
            dropped: 0,
            max_score: 0.0,
            skip,
            reason,
        });
    }
    Some(SemOutcome {
        body: out_body,
        changed,
        scanned: num("scanned"),
        candidates,
        dropped: num("dropped"),
        max_score: result
            .get("max_score")
            .and_then(|x| x.as_f64())
            .unwrap_or(0.0),
        skip,
        reason,
    })
}

/// 规则列文本截断（事件行太长会撑爆 LuCI 表格渲染）。
fn trunc(s: &str, max: usize) -> String {
    let mut out = String::with_capacity(max + 3);
    for (i, ch) in s.chars().enumerate() {
        if i >= max {
            out.push_str("...");
            return out;
        }
        out.push(ch);
    }
    out
}

/// HTML 语义净化记账：页数、删除数、隐藏数、shadow 观察数，并把动作写进
/// `block-events.jsonl`（engine=rust-semhtal），让「最近拦截」与日志页都能看到。
fn note_html_semantic(state: &State, host: &str, url: &str, r: &netsanitizer_engine::semhtml::Out) {
    let c = &state.counters;
    c.semantic_html_pages.fetch_add(1, Ordering::Relaxed);
    if r.removed > 0 {
        c.semantic_html_dropped
            .fetch_add(r.removed as u64, Ordering::Relaxed);
    }
    if r.hidden > 0 {
        c.semantic_html_hidden
            .fetch_add(r.hidden as u64, Ordering::Relaxed);
    }
    if r.max_score > 0.0 {
        let milli = (r.max_score * 1000.0).round().min(u64::MAX as f64) as u64;
        c.semantic_html_max_score_milli
            .fetch_max(milli, Ordering::Relaxed);
    }
    let shadow = state.semhtml.mode != netsanitizer_engine::semhtml::Mode::Enforce;
    if shadow {
        if r.removed > 0 || r.hidden > 0 {
            c.semantic_html_shadow.fetch_add(1, Ordering::Relaxed);
            let rule = format!(
                "would:删{} 隐{} {}",
                r.removed,
                r.hidden,
                trunc(&r.top_reason, 40)
            );
            log_event("html", "rust-semhtml-shadow", host, url, &rule, "");
        }
        return;
    }
    if !r.changed {
        return;
    }
    let rule = format!(
        "semantic:删{} 隐{} {}",
        r.removed,
        r.hidden,
        trunc(&r.top_reason, 40)
    );
    log_event("html", "rust-semhtml", host, url, &rule, "");
    if let Ok(mut rt) = state.runtime.lock() {
        rt.push_hit(edge_status::RecentHit {
            time: edge_status::hhmmss(edge_status::now_epoch()),
            host: host.to_string(),
            url: url.to_string(),
            rule,
            client: String::new(),
            kind: "html".to_string(),
            engine: "rust-semhtml".to_string(),
        });
    }
}

/// 语义引擎记账：调用数、扫描数、命中数、删除数、最高分，并在真正发生删除时
/// 写 `block-events.jsonl`（kind=semantic / engine=rust-semantic），
/// 让概览「最近拦截」与日志页都能看到语义引擎的删除动作。
fn note_semantic(state: &State, host: &str, url: &str, oc: &SemOutcome, bytes_in: u64) {
    let c = &state.counters;
    c.semantic_calls.fetch_add(1, Ordering::Relaxed);
    // 页数按"调用次数"记：skip（预筛未命中广告标记）也算处理过一页，
    // 否则概览上「语义过滤 0 页」会让用户误判引擎没工作。
    c.semantic_pages.fetch_add(1, Ordering::Relaxed);
    c.semantic_json.fetch_add(1, Ordering::Relaxed);
    c.semantic_scanned.fetch_add(oc.scanned, Ordering::Relaxed);
    c.semantic_candidates.fetch_add(oc.candidates, Ordering::Relaxed);
    if oc.max_score > 0.0 {
        let milli = (oc.max_score * 1000.0).round().min(u64::MAX as f64) as u64;
        c.semantic_max_score_milli.fetch_max(milli, Ordering::Relaxed);
    }
    if !oc.changed {
        return;
    }
    c.semantic_hit.fetch_add(1, Ordering::Relaxed);
    c.semantic_dropped.fetch_add(oc.dropped, Ordering::Relaxed);
    c.semantic_bytes_in.fetch_add(bytes_in, Ordering::Relaxed);
    c.semantic_bytes_out
        .fetch_add(oc.body.len() as u64, Ordering::Relaxed);
    // 规则列写“删了什么”，前端 title 可读：semantic:ad_list 等。
    let rule = if oc.reason.is_empty() {
        format!("semantic:{} 项", oc.dropped.max(1))
    } else {
        format!("semantic:{}", oc.reason)
    };
    log_event("semantic", "rust-semantic", host, url, &rule, "");
    if let Ok(mut rt) = state.runtime.lock() {
        rt.push_hit(edge_status::RecentHit {
            time: edge_status::hhmmss(edge_status::now_epoch()),
            host: host.to_string(),
            url: url.to_string(),
            rule,
            client: String::new(),
            kind: "semantic".to_string(),
            engine: "rust-semantic".to_string(),
        });
    }
}

fn block_response(host: &str, rule: &str) -> Response<ProxyBody> {
    let body = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>NetSanitizer 已拦截</title></head>\
         <body style=\"font-family:system-ui;margin:3rem\"><h2>NetSanitizer 已拦截</h2>\
         <p>域名：{host}</p><p>规则：{rule}</p><p>Rust 边缘 · HTTP/1.1 + HTTP/2</p></body></html>"
    );
    let mut resp = text_response(StatusCode::FORBIDDEN, &body);
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    resp
}

fn text_response(status: StatusCode, text: &str) -> Response<ProxyBody> {
    let body = Full::new(Bytes::from(text.to_string()))
        .map_err(|e| -> BoxError { match e {} })
        .boxed();
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(body)
        .expect("response")
}

/// 页面事件落 JSONL（与 Go `page_event_log` 同路径），供 autofr / 离线分析复用。
/// 只在事件真正记录成功时写一行；8MB 后轮转成 `.1`。
fn append_page_event(state: &State, ev: &pageguard::Event) {
    let Some(path) = state.page_log.as_deref() else {
        return;
    };
    let Ok(line) = serde_json::to_string(ev) else {
        return;
    };
    let _guard = match state.page_log_lock.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    if let Ok(md) = std::fs::metadata(path) {
        if md.len() > 8 * 1024 * 1024 {
            let _ = std::fs::rename(path, format!("{path}.1"));
        }
    }
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        // 整行一次 write_all：O_APPEND + 单次 write(2) 才能保证多进程不交错。
        let _ = f.write_all(format!("{line}\n").as_bytes());
    }
}

fn json_response(status: StatusCode, body: &str) -> Response<ProxyBody> {
    let mut resp = text_response(status, body);
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    resp
}

/// 该请求是否改用惰性 surrogate（与 Go `antiSurrogate` 同口径）。
/// 导航文档不替换，否则反拦截库的演示页会被打成空白。
fn anti_surrogate(state: &State, host: &str, raw_url: &str, dest: &str) -> Option<&'static str> {
    if dest.eq_ignore_ascii_case("document") {
        return None;
    }
    if !state.page.anti_enabled() {
        return None;
    }
    if state.page.config().anti_mode != "enforce" && !state.page.should_enforce(host) {
        return None;
    }
    let kind = pageguard::surrogate_kind(raw_url);
    if kind.is_empty() {
        None
    } else {
        Some(kind)
    }
}

fn surrogate_response(kind: &str) -> Response<ProxyBody> {
    let body = pageguard::surrogate(kind).as_bytes().to_vec();
    let len = body.len();
    let full = Full::new(Bytes::from(body))
        .map_err(|e| -> BoxError { match e {} })
        .boxed();
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/javascript; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::CONTENT_LENGTH, len.to_string())
        .body(full)
        .expect("surrogate response")
}

/// 页面端同源上报：只做观察计数，不参与放行/阻断决策。
/// 页面规则助手端点（HTTP/1.1 + HTTP/2）：与 Go 同口径，只认同源 POST + token。
async fn assistant_response(mut req: Request<Incoming>, state: &State, _host: &str) -> Response<ProxyBody> {
    let method = req.method().as_str().to_string();
    let token = req
        .headers()
        .get(HeaderName::from_static("x-netsanitizer-token"))
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let mut body = req.into_body();
    let mut buf: Vec<u8> = Vec::with_capacity(256);
    while let Some(frame) = body.frame().await {
        let frame = match frame {
            Ok(f) => f,
            Err(_) => break,
        };
        if let Some(data) = frame.data_ref() {
            if buf.len() + data.remaining() > assistant::MAX_BODY {
                return json_response(StatusCode::BAD_REQUEST, r#"{"ok":false,"error":"large"}"#);
            }
            buf.extend_from_slice(data.chunk());
        }
    }
    let (code, text) = state.assistant.handle(&method, &token, &buf);
    let status = StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    json_response(status, &text)
}

/// HTTP/3 版助手端点回包。
fn assistant_h3_reply(code: u16, text: &str) -> (Response<()>, H3Body) {
    let status = StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (
        Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
            .header(header::CONTENT_LENGTH, text.len().to_string())
            .body(())
            .expect("h3 assistant response"),
        H3Body::Buffered(Bytes::from(text.to_string())),
    )
}

async fn page_event_response(
    mut req: Request<Incoming>,
    state: &State,
    host: &str,
    client: &str,
) -> Response<ProxyBody> {
    if !state.page.anti_enabled() && !state.page.behavior_enabled() {
        return text_response(StatusCode::NOT_FOUND, "pageguard disabled");
    }
    if req.method() != Method::POST {
        return json_response(StatusCode::FORBIDDEN, r#"{"ok":false,"error":"method"}"#);
    }
    let token = req
        .uri()
        .query()
        .unwrap_or_default()
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .find(|(k, _)| *k == "token")
        .map(|(_, v)| percent_decode(v))
        .unwrap_or_default();
    if token != pageguard::PAGE_TOKEN {
        return json_response(StatusCode::FORBIDDEN, r#"{"ok":false,"error":"token"}"#);
    }
    let mut body = req.into_body();
    let mut buf: Vec<u8> = Vec::with_capacity(256);
    let mut too_large = false;
    while let Some(frame) = body.frame().await {
        let frame = match frame {
            Ok(f) => f,
            Err(_) => break,
        };
        if let Some(data) = frame.data_ref() {
            if buf.len() + data.remaining() > 8 * 1024 {
                too_large = true;
                break;
            }
            buf.extend_from_slice(data.chunk());
        }
    }
    if too_large {
        return json_response(StatusCode::BAD_REQUEST, r#"{"ok":false,"error":"large"}"#);
    }
    let mut ev: pageguard::Event = match serde_json::from_slice(&buf) {
        Ok(v) => v,
        Err(_) => return json_response(StatusCode::BAD_REQUEST, r#"{"ok":false,"error":"json"}"#),
    };
    if ev.host.trim().is_empty() {
        ev.host = host.to_string();
    }
    if !ev.valid() {
        return json_response(StatusCode::BAD_REQUEST, r#"{"ok":false,"error":"invalid"}"#);
    }
    if state.page.record(ev.clone()) {
        append_page_event(state, &ev);
        notify_go_page_signal(state, &ev);
        // 主动 DOM 防护命中直接进「最近拦截」，LuCI 无需再绕 Go content_hits 合并。
        if ev.kind == "domguard" {
            record_dom_hit(state, client, &ev.host, &ev.url, &ev.detail);
        }
        json_response(StatusCode::OK, r#"{"ok":true}"#)
    } else {
        json_response(StatusCode::OK, r#"{"ok":true,"dedup":true}"#)
    }
}

/// HTTP/3 版页面事件端点：body 已由 h3 侧读完，直接解析。
fn page_event_h3(
    method: &Method,
    uri: &Uri,
    state: &State,
    host: &str,
    body: &[u8],
) -> (Response<()>, H3Body) {
    let reply = |status: StatusCode, text: &str| {
        (
            Response::builder()
                .status(status)
                .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
                .header(header::CONTENT_LENGTH, text.len().to_string())
                .body(())
                .expect("h3 pageguard response"),
            H3Body::Buffered(Bytes::from(text.to_string())),
        )
    };
    if !state.page.anti_enabled() && !state.page.behavior_enabled() {
        let (resp, data) = text_h3(StatusCode::NOT_FOUND, "pageguard disabled");
        return (resp, H3Body::Buffered(data));
    }
    if method != Method::POST {
        return reply(StatusCode::FORBIDDEN, r#"{"ok":false,"error":"method"}"#);
    }
    let token = uri
        .query()
        .unwrap_or_default()
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .find(|(k, _)| *k == "token")
        .map(|(_, v)| percent_decode(v))
        .unwrap_or_default();
    if token != pageguard::PAGE_TOKEN {
        return reply(StatusCode::FORBIDDEN, r#"{"ok":false,"error":"token"}"#);
    }
    if body.len() > 8 * 1024 {
        return reply(StatusCode::BAD_REQUEST, r#"{"ok":false,"error":"large"}"#);
    }
    let mut ev: pageguard::Event = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => return reply(StatusCode::BAD_REQUEST, r#"{"ok":false,"error":"json"}"#),
    };
    if ev.host.trim().is_empty() {
        ev.host = host.to_string();
    }
    if !ev.valid() {
        return reply(StatusCode::BAD_REQUEST, r#"{"ok":false,"error":"invalid"}"#);
    }
    if state.page.record(ev.clone()) {
        append_page_event(state, &ev);
        notify_go_page_signal(state, &ev);
        if ev.kind == "domguard" {
            record_dom_hit(state, "h3", &ev.host, &ev.url, &ev.detail);
        }
        reply(StatusCode::OK, r#"{"ok":true}"#)
    } else {
        reply(StatusCode::OK, r#"{"ok":true,"dedup":true}"#)
    }
}

fn apply_request_actions<B>(req: &mut Request<B>, hit: &netsanitizer_engine::MatchResult) {
    apply_request_header_actions(req.headers_mut(), hit);
    if hit.remove_params.is_empty() {
        return;
    }
    let path = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/");
    let new_path = rewrite_path_query(path, &hit.remove_params);
    if new_path != path {
        if let Ok(uri) = new_path.parse::<Uri>() {
            *req.uri_mut() = uri;
        }
    }
}

fn apply_request_header_actions(headers: &mut HeaderMap, hit: &netsanitizer_engine::MatchResult) {
    if hit.remove_cookies.is_empty() {
        return;
    }
    let values: Vec<String> = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(str::to_string)
        .collect();
    if values.is_empty() {
        return;
    }
    let kept: Vec<String> = values
        .iter()
        .map(|raw| filter_cookie_value(raw, &hit.remove_cookies))
        .filter(|v| !v.is_empty())
        .collect();
    headers.remove(header::COOKIE);
    if !kept.is_empty() {
        if let Ok(v) = HeaderValue::from_str(&kept.join("; ")) {
            headers.insert(header::COOKIE, v);
        }
    }
}

fn filter_cookie_value(raw: &str, specs: &[String]) -> String {
    let mut inverse = false;
    let mut all = false;
    let mut names = Vec::new();
    let mut regexes = Vec::new();
    for s in specs {
        let s = s.trim();
        if s.is_empty() {
            continue;
        }
        if s == "*" {
            all = true;
            continue;
        }
        let (neg, name) = if let Some(rest) = s.strip_prefix('~') {
            (true, rest.trim())
        } else {
            (false, s)
        };
        inverse |= neg;
        if name.len() > 2 && name.starts_with('/') && name.ends_with('/') {
            if let Ok(re) = Regex::new(&format!("(?i){}", &name[1..name.len() - 1])) {
                regexes.push(re);
            }
        } else if !name.is_empty() {
            names.push(name.to_string());
        }
    }

    let mut keep = Vec::new();
    for part in raw.split(';') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let key = part
            .split_once('=')
            .map(|(k, _)| k.trim())
            .unwrap_or(part);
        let mut hit = all;
        if inverse {
            hit = false;
        }
        if names.iter().any(|n| n == key) {
            hit = true;
        }
        if regexes.iter().any(|re| re.is_match(key)) {
            hit = true;
        }
        if inverse {
            hit = !hit;
        }
        if !hit {
            keep.push(part.to_string());
        }
    }
    keep.join("; ")
}

fn rewrite_path_query(path: &str, specs: &[String]) -> String {
    let Some((base, raw_query)) = path.split_once('?') else {
        return path.to_string();
    };
    if raw_query.is_empty() || specs.is_empty() {
        return path.to_string();
    }

    let mut inverse = false;
    let mut all = false;
    let mut names = Vec::new();
    let mut regexes = Vec::new();
    for s in specs {
        let s = s.trim();
        if s.is_empty() {
            continue;
        }
        if s == "*" {
            all = true;
            continue;
        }
        let (neg, name) = if let Some(rest) = s.strip_prefix('~') {
            (true, rest.trim())
        } else {
            (false, s)
        };
        inverse |= neg;
        if name.len() > 2 && name.starts_with('/') && name.ends_with('/') {
            if let Ok(re) = Regex::new(&format!("(?i){}", &name[1..name.len() - 1])) {
                regexes.push(re);
            }
        } else if !name.is_empty() {
            names.push(name.to_string());
        }
    }

    let kept: Vec<&str> = raw_query
        .split('&')
        .filter(|part| {
            if part.is_empty() {
                return true;
            }
            let key = part.split_once('=').map(|(k, _)| k).unwrap_or(part);
            let key = percent_decode(key);
            let mut hit = all;
            if inverse {
                hit = false;
            }
            if names.iter().any(|n| n == &key) {
                hit = true;
            }
            if regexes.iter().any(|re| re.is_match(&key)) {
                hit = true;
            }
            if inverse {
                hit = !hit;
            }
            !hit
        })
        .collect();

    if kept.is_empty() {
        base.to_string()
    } else {
        format!("{base}?{}", kept.join("&"))
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(a), Some(b)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                out.push(a * 16 + b);
                i += 3;
                continue;
            }
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn apply_response_actions(
    headers: &mut HeaderMap,
    hit: &netsanitizer_engine::MatchResult,
    strip_all_cookies: bool,
) {
    for name in &hit.remove_headers {
        if let Ok(name) = HeaderName::from_bytes(name.as_bytes()) {
            headers.remove(name);
        }
    }
    if strip_all_cookies {
        headers.remove(header::SET_COOKIE);
    } else if hit.strip_set_cookie {
        filter_set_cookie(headers, &hit.set_cookie_names);
    }

    let mut csp = hit.csp.clone();
    if hit.inline_script {
        if !csp.is_empty() {
            csp.push_str("; ");
        }
        csp.push_str("script-src 'self' 'unsafe-eval' https: http: data: blob:");
    }
    if hit.inline_font {
        if !csp.is_empty() {
            csp.push_str("; ");
        }
        csp.push_str("font-src 'self' https: http:");
    }
    if !csp.is_empty() {
        if let Ok(v) = HeaderValue::from_str(&csp) {
            headers.append(
                HeaderName::from_static("content-security-policy"),
                v,
            );
        }
    }
    if !hit.permissions.is_empty() {
        if let Ok(v) = HeaderValue::from_str(&hit.permissions) {
            headers.insert(
                HeaderName::from_static("permissions-policy"),
                v,
            );
        }
    }
}

fn filter_set_cookie(headers: &mut HeaderMap, names: &[String]) {
    let values: Vec<String> = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(str::to_string)
        .collect();
    if values.is_empty() {
        return;
    }
    headers.remove(header::SET_COOKIE);
    if names.is_empty() {
        return;
    }
    for value in values {
        let name = value
            .split_once('=')
            .map(|(n, _)| n.trim())
            .unwrap_or("");
        if names.iter().any(|n| n.eq_ignore_ascii_case(name)) {
            continue;
        }
        if let Ok(v) = HeaderValue::from_str(&value) {
            headers.append(header::SET_COOKIE, v);
        }
    }
}

fn redirect_resource(spec: &str) -> (StatusCode, Option<&'static str>, Vec<u8>, Option<String>) {
    let lower = spec.trim().to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return (
            StatusCode::FOUND,
            None,
            Vec::new(),
            Some(spec.trim().to_string()),
        );
    }
    let (ct, body) = match lower.as_str() {
        "blank-js" => ("application/javascript; charset=utf-8", Vec::new()),
        "blank-css" => ("text/css; charset=utf-8", Vec::new()),
        "blank-html" => ("text/html; charset=utf-8", b"<!doctype html><title></title>".to_vec()),
        "blank-txt" | "blank-text" => ("text/plain; charset=utf-8", Vec::new()),
        "1x1.gif" => ("image/gif", TRANSPARENT_GIF.to_vec()),
        "blank-mp4" => ("video/mp4", Vec::new()),
        "empty" => return (StatusCode::OK, None, Vec::new(), None),
        _ => ("text/plain; charset=utf-8", Vec::new()),
    };
    (StatusCode::OK, Some(ct), body, None)
}

fn redirect_response(spec: &str) -> Response<ProxyBody> {
    let (status, ct, body, location) = redirect_resource(spec);
    let mut builder = Response::builder().status(status);
    if let Some(ct) = ct {
        builder = builder.header(header::CONTENT_TYPE, ct);
    }
    if let Some(location) = location {
        builder = builder.header(header::LOCATION, location);
    }
    builder
        .header(header::CONTENT_LENGTH, body.len().to_string())
        .header(header::CACHE_CONTROL, "max-age=31536000")
        .body(
            Full::new(Bytes::from(body))
                .map_err(|e| -> BoxError { match e {} })
                .boxed(),
        )
        .unwrap_or_else(|_| text_response(StatusCode::INTERNAL_SERVER_ERROR, "redirect stub error"))
}

fn redirect_response_h3(spec: &str) -> (Response<()>, H3Body) {
    let (status, ct, body, location) = redirect_resource(spec);
    let mut builder = Response::builder().status(status);
    if let Some(ct) = ct {
        builder = builder.header(header::CONTENT_TYPE, ct);
    }
    if let Some(location) = location {
        builder = builder.header(header::LOCATION, location);
    }
    let resp = builder
        .header(header::CONTENT_LENGTH, body.len().to_string())
        .header(header::CACHE_CONTROL, "max-age=31536000")
        .body(())
        .unwrap_or_else(|_| Response::builder().status(StatusCode::INTERNAL_SERVER_ERROR).body(()).unwrap());
    (resp, H3Body::Buffered(Bytes::from(body)))
}

const TRANSPARENT_GIF: &[u8] = &[
    0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, 0xff, 0xff,
    0xff, 0x00, 0x00, 0x00, 0x21, 0xf9, 0x04, 0x01, 0x0a, 0x00, 0x01, 0x00, 0x2c, 0x00, 0x00,
    0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x44, 0x01, 0x00, 0x3b,
];

/// 隐私请求头（隐身模式）。批 1：声明不接受追踪 + 去掉 Chrome 实验分组 ID。
/// 只动请求头，与规则库、域名名单无关；批 4 会把跨站 Referer 降级并入此处。
fn apply_privacy_headers(headers: &mut HeaderMap) {
    headers.insert(HeaderName::from_static("dnt"), HeaderValue::from_static("1"));
    headers.insert(
        HeaderName::from_static("sec-gpc"),
        HeaderValue::from_static("1"),
    );
    headers.remove(HeaderName::from_static("x-client-data"));
    prefer_identity_for_document(headers);
}

/// 文档请求只要明文：`transform_response` 见到 `Content-Encoding` 就原样放行，
/// 于是 gzip/br 站点的 HTML 完全跳过 CSS 隐藏、scriptlet、pageguard、主动 DOM 防护——
/// 这正是「净化引擎触发太少」的主因（163/新浪/IT之家 首页都是压缩响应）。
/// 只对 HTML 文档去掉压缩协商，JS/CSS/JSON/图片等仍保留压缩，避免整体放大带宽。
fn prefer_identity_for_document(headers: &mut HeaderMap) {
    let is_doc = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.contains("text/html"))
        .unwrap_or(false)
        || headers
            .get("sec-fetch-dest")
            .and_then(|v| v.to_str().ok())
            .map(|v| v.eq_ignore_ascii_case("document"))
            .unwrap_or(false);
    if is_doc {
        headers.remove(header::ACCEPT_ENCODING);
        headers.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("identity"));
    }
}

fn strip_hop_headers(headers: &mut hyper::HeaderMap) {
    for name in [
        header::CONNECTION,
        header::PROXY_AUTHENTICATE,
        header::PROXY_AUTHORIZATION,
        header::TE,
        header::TRAILER,
        header::TRANSFER_ENCODING,
        header::UPGRADE,
    ] {
        headers.remove(name);
    }
    headers.remove("proxy-connection");
    headers.remove("keep-alive");
}

/// DFI 只对“媒体流形状”做 host 级封禁；文档导航与页面静态资源即便命中
/// host 级条目也必须放行，否则一条误判成 video-stream 的条目会把整站
/// HTML/JS/CSS 一起 403（v.qq.com 白屏事故即此原因）。
fn dfi_document_bypass(dest: &str, path: &str, accept: &str) -> bool {    match dest {
        "document" | "iframe" | "frame" | "script" | "style" | "image" | "font" | "manifest" => {
            return true
        }
        _ => {}
    }
    let a = accept.to_ascii_lowercase();
    if a.contains("text/html") || a.contains("application/xhtml") || a.contains("text/css") {
        return true;
    }
    let p = path.split('?').next().unwrap_or("").to_ascii_lowercase();
    let ext = p.rsplit('.').next().unwrap_or("");
    matches!(
        ext,
        "html" | "htm" | "xhtml" | "js" | "mjs" | "css" | "json" | "ico" | "svg" | "png" | "jpg"
            | "jpeg" | "gif" | "webp" | "woff" | "woff2" | "ttf"
    )
}

/// DFI host 封禁只允许作用于明确的媒体请求。
/// 判据必须窄：路径带媒体后缀，或 Accept 明确要求音视频/二进制流。
/// 导航文档、JS/CSS/JSON、XHR 与 App 直连一律不参与，避免一条流量形状
/// 误判把整站打成白屏。
fn dfi_media_request(method: &str, path: &str, accept: &str) -> bool {
    let m = method.trim();
    if !m.eq_ignore_ascii_case("GET") && !m.eq_ignore_ascii_case("HEAD") {
        return false;
    }
    let p = path.split('?').next().unwrap_or("").to_ascii_lowercase();
    for suf in [
        ".m4s", ".mp4", ".m4v", ".ts", ".m3u8", ".mpd", ".flv", ".m4a", ".mp3", ".aac", ".webm",
        ".mkv", ".mov", ".f4v", ".hls", ".dash",
    ] {
        if p.ends_with(suf) {
            return true;
        }
    }
    let a = accept.to_ascii_lowercase();
    a.contains("video/")
        || a.contains("audio/")
        || a.contains("application/octet-stream")
        || a.contains("dash+xml")
}

/// 内容域 / 共享视频 CDN：正片与贴片广告共用同一 host，DFI 的 host 级封禁
/// 在这里必然误伤正片，一律不执行（贴片由 URL/分片级规则处理）。
fn dfi_content_host(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() {
        return false;
    }
    for suf in [
        ".hdslb.com",
        ".bilivideo.com",
        ".bilivideo.cn",
        ".bilibili.com",
        ".douyin.com",
        ".iesdouyin.com",
        ".douyinvod.com",
        ".byteimg.com",
        ".pstatp.com",
        ".ixigua.com",
        ".ixiguavideo.com",
        ".snssdk.com",
        ".amemv.com",
        ".huoshan.com",
        ".zjcdn.com",
        ".mountaintoys.cn",
        ".deepseek.com",
        ".nexitech.cn",
        ".huatongcloud.com",
        ".doubao.com",
        ".feishu.cn",
        ".larkoffice.com",
        ".v.qq.com",
        ".video.qq.com",
        ".qqvideo.com",
        ".tc.qq.com",
        ".iqiyi.com",
        ".iqiyi.net",
        ".youku.com",
        ".mgtv.com",
        ".le.com",
    ] {
        if h == suf.trim_start_matches('.') || h.ends_with(suf) {
            return true;
        }
    }
    false
}

fn header_str(req: &Request<Incoming>, name: header::HeaderName) -> String {
    req.headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

fn host_from_url(raw: &str) -> Option<String> {
    let u = url::Url::parse(raw.trim()).ok()?;
    let h = u.host_str()?.trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() { None } else { Some(h) }
}

fn split_host(value: &str) -> (String, Option<u16>) {
    let value = value.trim();
    if let Some(rest) = value.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let host = rest[..end].to_string();
            let port = rest[end + 1..]
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok());
            return (host, port);
        }
    }
    if let Some((host, port)) = value.rsplit_once(':') {
        if !host.contains(':') && port.chars().all(|c| c.is_ascii_digit()) {
            if let Ok(p) = port.parse::<u16>() {
                return (host.to_string(), Some(p));
            }
        }
    }
    (value.trim_end_matches('.').to_string(), None)
}

fn build_client_config() -> Result<Arc<rustls::ClientConfig>, BoxError> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

fn load_or_create_ca(
    dir: &Path,
) -> Result<(CertificateParams, KeyPair, CertificateDer<'static>), BoxError> {
    std::fs::create_dir_all(dir)?;
    let cert_path = dir.join("ca.crt");
    let key_path = dir.join("ca.key");
    if cert_path.exists() && key_path.exists() {
        let cert_pem = std::fs::read_to_string(&cert_path)?;
        let key_pem = std::fs::read_to_string(&key_path)?;
        let key = KeyPair::from_pem(&key_pem)?;
        let params = CertificateParams::from_ca_cert_pem(&cert_pem)?;
        let der = rustls_pemfile::certs(&mut Cursor::new(cert_pem.as_bytes()))
            .next()
            .transpose()?
            .ok_or("ca.crt has no certificate")?;
        return Ok((params, key, der));
    }

    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name.push(DnType::CommonName, "NetSanitizer Local CA");
    params.distinguished_name.push(DnType::OrganizationName, "NetSanitizer");
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let key = KeyPair::generate()?;
    let cert = params.clone().self_signed(&key)?;
    std::fs::write(&cert_path, cert.pem())?;
    std::fs::write(&key_path, key.serialize_pem())?;
    let der = cert.der().clone();
    Ok((params, key, der))
}

impl State {
    fn is_passthrough(&self, host: &str) -> bool {
        let h = host.trim_end_matches('.').to_ascii_lowercase();
        // 内置兼容名单（Go policy.builtinPassthrough 同份）：金融/更新/游戏/CDN 等
        // 一律直通，优先级低于 is_sni_block（后者在 handle_conn 里先判）。
        if self.builtin.iter().any(|s| {
            !s.is_empty()
                && (h == *s
                    || h.strip_suffix(s)
                        .map(|p| p.ends_with('.'))
                        .unwrap_or(false))
        }) {
            return true;
        }
        let list = match self.passthrough.read() {
            Ok(v) => v,
            Err(e) => e.into_inner(),
        };
        list.iter().any(|s| {
            !s.is_empty()
                && (h == *s
                    || h.strip_suffix(s)
                        .map(|p| p.ends_with('.'))
                        .unwrap_or(false))
        })
    }

    /// 记录一次“客户端拒绝我们证书”的握手失败，写入学习表并立即生效。
    /// 与 Go policy 的 `LearnPassthrough` 同口径：广告承载域不做长期直通。
    /// 证书固定预判表的 key：`客户端IP|主机`。
    fn cert_reject_key(ip: std::net::IpAddr, host: &str) -> String {
        format!(
            "{ip}|{}",
            host.trim().trim_end_matches('.').to_ascii_lowercase()
        )
    }

    /// 启动时把预判表读回内存（顺手丢掉过期条目）。
    fn load_cert_reject(&self) {
        if self.cert_reject_path.is_empty() {
            return;
        }
        let Ok(text) = std::fs::read_to_string(&self.cert_reject_path) else {
            return;
        };
        let now_ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut map = match self.cert_reject.lock() {
            Ok(v) => v,
            Err(e) => e.into_inner(),
        };
        // 正常 TTL 只有 1800s，剩余时间超过 24h 的时间戳必然是脏数据
        // （多进程并发追加把两条记录粘成 "17983756061798375606"、或系统时钟回拨），
        // 直接丢。否则 Instant::now() + Duration 会溢出 panic，把整个边缘进程打崩。
        const MAX_REMAIN: u64 = 86_400;
        let mut keep: Vec<String> = Vec::new();
        for line in text.lines() {
            let mut it = line.split('\t');
            let (Some(ts), Some(ip), Some(host)) = (it.next(), it.next(), it.next()) else {
                continue;
            };
            let Ok(ts) = ts.trim().parse::<u64>() else { continue };
            if ts <= now_ts {
                continue;
            }
            let remain = ts - now_ts;
            if remain == 0 || remain > MAX_REMAIN {
                continue;
            }
            let ip = ip.trim();
            if ip.parse::<std::net::IpAddr>().is_err() {
                continue;
            }
            let host = host.trim();
            if host.is_empty() || !host.contains('.') {
                continue;
            }
            let host = host.to_ascii_lowercase();
            let key = format!("{ip}|{host}");
            map.insert(
                key,
                Instant::now() + std::time::Duration::from_secs(remain),
            );
            keep.push(format!("{ts}\t{ip}\t{host}"));
        }
        drop(map);
        // 压实：只回写有效行，脏行/过期行不再长期累积（否则文件只增不减）。
        if keep.len() != text.lines().count() {
            let mut body = String::with_capacity(keep.len() * 48);
            for l in &keep {
                body.push_str(l);
                body.push('\n');
            }
            let tmp = format!("{}.tmp", self.cert_reject_path);
            if std::fs::write(&tmp, body.as_bytes()).is_ok()
                && std::fs::rename(&tmp, &self.cert_reject_path).is_err()
            {
                let _ = std::fs::remove_file(&tmp);
            }
        }
    }

    /// 该客户端对这台主机之前拒过我们的证书吗（窗口内）。
    fn cert_reject_hit(&self, ip: std::net::IpAddr, host: &str) -> bool {
        if self.cert_reject_path.is_empty() || host.is_empty() {
            return false;
        }
        let key = Self::cert_reject_key(ip, host);
        let mut map = match self.cert_reject.lock() {
            Ok(v) => v,
            Err(e) => e.into_inner(),
        };
        let now = Instant::now();
        map.retain(|_, exp| *exp > now);
        map.contains_key(&key)
    }

    /// 记住「这个客户端 + 这台主机不要 MITM」，并追加落盘，重启后仍生效。
    fn cert_reject_record(&self, ip: std::net::IpAddr, host: &str) {
        let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if h.is_empty() || !h.contains('.') || self.cert_reject_path.is_empty() {
            return;
        }
        // 广告域不学：它在握手前就该被掐断，学成直通等于放行。
        if self.is_sni_block(&h) {
            return;
        }
        const TTL: u64 = 1800;
        let key = Self::cert_reject_key(ip, &h);
        let fresh = {
            let mut map = match self.cert_reject.lock() {
                Ok(v) => v,
                Err(e) => e.into_inner(),
            };
            map.insert(key, Instant::now() + std::time::Duration::from_secs(TTL))
                .is_none()
        };
        if fresh {
            self.counters.cert_reject_learn.fetch_add(1, Ordering::Relaxed);
        }
        let now_ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.cert_reject_path)
        {
            use std::io::Write as _;
            // 多进程/多实例会并发写同一个文件：必须把整行先拼好再一次性 write_all，
            // 走单次 write(2) + O_APPEND，才能避免两条记录按字段交错成脏行。
            let line = format!("{}\t{}\t{}\n", now_ts + TTL, ip, h);
            let _ = f.write_all(line.as_bytes());
        }
    }

    /// 记录「该 host 的主文档已成功解密并处理」。
    /// 之后再出现握手失败（多是同站资源域或客户端偶发），不允许学习整站直通。
    fn note_doc_verified(&self, host: &str) {
        let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if h.is_empty() || !h.contains('.') {
            return;
        }
        let fresh = self
            .doc_verified
            .lock()
            .map(|mut set| {
                if set.len() > 8192 {
                    set.clear();
                }
                set.insert(h.clone())
            })
            .unwrap_or(false);
        if !fresh || self.doc_verified_path.is_empty() {
            return;
        }
        // 落盘（一次 write_all 写整行，O_APPEND 防多实例交错）：
        // 重启后仍知道这些站能正常解密，不会因为启动初期的偶发握手失败被学成直通。
        use std::io::Write as _;
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.doc_verified_path)
        {
            let _ = f.write_all(format!("{h}\n").as_bytes());
        }
    }

    fn doc_is_verified(&self, host: &str) -> bool {
        self.doc_verified
            .lock()
            .map(|set| set.contains(host))
            .unwrap_or(false)
    }

    /// QUIC 证书被客户端拒绝：只记短窗口（10 分钟），只拒 QUIC。
    /// 绝不写 learned.tsv —— 浏览器不信任本地 CA 的 QUIC 证书是客户端策略，
    /// 它会自动回落 TCP，而 TCP 侧我们必须继续解密过滤。
    /// 返回是否首次记录（用于日志降噪）。
    fn note_h3_reject(&self, host: &str) -> bool {
        let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if h.is_empty() {
            return false;
        }
        let now = Instant::now();
        let window = std::time::Duration::from_secs(600);
        if let Ok(mut map) = self.h3_reject.lock() {
            if map.len() > 4096 {
                map.retain(|_, exp| *exp > now);
            }
            let fresh = !map.get(&h).map(|exp| *exp > now).unwrap_or(false);
            map.insert(h, now + window);
            fresh
        } else {
            false
        }
    }

    fn h3_is_rejected(&self, host: &str) -> bool {
        let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
        self.h3_reject
            .lock()
            .map(|map| map.get(&h).map(|exp| *exp > Instant::now()).unwrap_or(false))
            .unwrap_or(false)
    }

    fn learn_host(&self, host: &str, why: &str) {        let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if h.is_empty() || !h.contains('.') || self.learn_path.is_empty() {
            return;
        }
        // 主文档能正常解密的站点绝不学直通：一次资源域握手失败就把整站踢出净化，
        // 表现就是「进了大站看不到任何删除动作」。
        if self.doc_is_verified(&h) {
            self.counters.learn_skip.fetch_add(1, Ordering::Relaxed);
            eprintln!("netsanitizer-edge: learn skip {h} (doc-verified, {why})");
            return;
        }
        // 广告承载域：与 Go 同口径只给短窗口（10 分钟）直通，到期重新探测 MITM。
        let ad_hold = self.is_ad_hold(&h);
        // 广告承载域（SNI 前置阻断表）本来就被 guard 在握手前掐断，绝不能学成直通，
        // 否则一旦 guard 停掉或 QUIC 绕过，广告域就彻底放行了。
        if self.is_sni_block(&h) {
            self.counters.learn_skip.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let ttl = if ad_hold { self.learn_ttl.min(600) } else { self.learn_ttl };
        {
            let mut list = match self.passthrough.write() {
                Ok(v) => v,
                Err(e) => e.into_inner(),
            };
            if list.iter().any(|s| s == &h) {
                return;
            }
            list.push(h.clone());
            self.learned_count.fetch_add(1, Ordering::Relaxed);
            if ad_hold {
                self.counters.learn_skip.fetch_add(1, Ordering::Relaxed);
            } else {
                self.counters.learn_add.fetch_add(1, Ordering::Relaxed);
            }
        }
        let exp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
            + ttl;
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.learn_path)
        {
            // 一次 write_all 写整行，避免多实例并发追加时字段交错成脏行。
            let _ = f.write_all(format!("{exp}\t{h}\n").as_bytes());
        }
        eprintln!(
            "netsanitizer-edge: learn passthrough {h} ({why}{}) ttl={ttl}s",
            if ad_hold { ",ad-hold" } else { "" }
        );
    }

    fn is_ad_hold(&self, host: &str) -> bool {
        let h = host.trim_end_matches('.').to_ascii_lowercase();
        self.ad_hold.iter().any(|s| {
            !s.is_empty()
                && (h == *s
                    || h.strip_suffix(s)
                        .map(|p| p.ends_with('.'))
                        .unwrap_or(false))
        })
    }

    /// 精确 host 命中 SNI 前置阻断表（`||host^` / `host` 两种写法）。
    fn is_sni_block(&self, host: &str) -> bool {
        if self.sni_block.is_empty() {
            return false;
        }
        let h = host.trim_end_matches('.').to_ascii_lowercase();
        self.sni_block.iter().any(|s| s == &h)
    }

    fn is_go_decrypt(&self, host: &str) -> bool {
        let h = host.trim_end_matches('.').to_ascii_lowercase();
        self.go_decrypt.iter().any(|s| {
            !s.is_empty()
                && (h == *s
                    || h.strip_suffix(s)
                        .map(|p| p.ends_with('.'))
                        .unwrap_or(false))
        })
    }

    /// 返回需要交给 Go 的原因；None 表示 Rust 自己处理。
    fn delegate_reason(&self, info: &HelloInfo) -> Option<&'static str> {
        if self.go_fallback.is_none() {
            return None;
        }
        if let Some(host) = info.sni.as_deref() {
            if self.is_go_decrypt(host) {
                return Some("host-list");
            }
        }
        // ECH：外层 SNI 仍是明文（Chrome 的 public_name 通常就是站点自身域名，
        // 例如 www.ithome.com），只要拿得到 SNI 就自己 MITM——交给 Go 只会走
        // url-only 策略，内容层（CSS/scriptlet/domguard）全部失效，这是
        // 「净化引擎触发太少」的主因之一。拿不到 SNI 才回退给 Go。
        // 若 MITM 后客户端拒绝证书，下面的握手失败分支会照常写入
        // learned.tsv（client-cert-reject，TTL 4h），不会形成反复失败。
        if info.ech && info.sni.is_none() {
            return Some("ech");
        }
        if info.sni.is_none() {
            return Some("no-sni");
        }
        if !info.ecdsa_ok {
            return Some("rsa-only");
        }
        None
    }
}

/// 与 Go `policy.builtinPassthrough()` 同一份内置兼容直通名单。
/// 金融支付、系统更新、游戏平台、安全软件与媒体 CDN 等对 MITM 敏感的域，
/// 任何 decrypt 模式下都直通，避免证书固定/更新校验失败/视频吞吐损耗。
/// 注意：`byteimg.com` 等整域直通时，广告子域（ad-sign.byteimg.com）仍靠
/// sni_block.txt + guard nft 层精确阻断，阻断优先级高于这里的直通。
fn builtin_passthrough() -> Vec<String> {
    const LIST: &[&str] = &[
        "alipay.com",
        "tenpay.com",
        "unionpay.com",
        "paypal.com",
        "icbc.com.cn",
        "ccb.com",
        "cmbchina.com",
        "boc.cn",
        "gov.cn",
        "gov.hk",
        "12306.cn",
        "apple.com",
        "icloud.com",
        "microsoft.com",
        "windowsupdate.com",
        "steampowered.com",
        "epicgames.com",
        "blizzard.com",
        "kaspersky.com",
        "bitdefender.com",
        "bitdefender.net",
        "eset.com",
        "symantec.com",
        "adguard.org",
        "adguard.com",
        "adtidy.org",
        "nvidia.com",
        "amd.com",
        "digicert.com",
        "doubao.com",
        "byteimg.com",
        "googlevideo.com",
        "bilivideo.com",
        "akamaized.net",
        "cloudfront.net",
        "fastly.net",
        "video.qq.com",
        "upaas.quark.cn",
        "roceos.com",
        "dbankcloud.cn",
        "beacon.qq.com",
        "kooldns.com",
        "nimbus.bitdefender.net",
    ];
    LIST.iter().map(|s| s.to_string()).collect()
}

/// 启动时告警：sni_block 里的精确 host 若落在 passthrough/builtin 的整域后缀下，
/// 说明这是“整域直通 + 子域阻断”组合。`handle_conn` 与 H3 解析器里
/// `is_sni_block` 都排在 `is_passthrough` 之前，所以阻断优先、不依赖 nft 兜底；
/// 这里只做一行汇总告警（旧版逐条打印把 syslog 刷满，且文案与实际优先级相反）。
/// 只做可观测性告警，不改行为。
fn warn_sni_passthrough_conflict(sni_block: &[String], passthrough: &[String], builtin: &[String]) {
    let mut hits: Vec<String> = Vec::new();
    for s in sni_block {
        for p in passthrough.iter().chain(builtin.iter()) {
            let covered = s == p
                || s.strip_suffix(p.as_str())
                    .map(|rest| rest.ends_with('.'))
                    .unwrap_or(false);
            if covered {
                if hits.len() < 5 {
                    hits.push(format!("{s}⊂{p}"));
                }
                break;
            }
        }
    }
    if !hits.is_empty() {
        eprintln!(
            "netsanitizer-edge: sni-block 与直通域重叠 {} 条（sni-block 优先，已先于直通判定）: {}",
            hits.len(),
            hits.join(", ")
        );
    }
}

fn load_passthrough(path: &str) -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(path) else {
        eprintln!("netsanitizer-edge: passthrough {path}: read failed");
        return Vec::new();
    };
    let list: Vec<String> = text
        .lines()
        .filter_map(|line| {
            let v = line.split('#').next().unwrap_or("").trim();
            if v.is_empty() {
                None
            } else {
                Some(v.trim_start_matches("*.").trim_end_matches('.').to_ascii_lowercase())
            }
        })
        .collect();
    eprintln!("netsanitizer-edge: passthrough {} entries from {path}", list.len());
    list
}

/// 读取证书固定学习表（与 Go policy 共用，格式 `exp\thost`）。
/// 过期条目（exp 小于当前时间）忽略；也兼容只写 host 的行。
fn load_learned(path: &str) -> Vec<String> {
    if path.is_empty() {
        return Vec::new();
    }
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (exp, host) = match line.split_once('\t') {
            Some((a, b)) => (a.trim().parse::<u64>().unwrap_or(0), b.trim()),
            None => (0, line),
        };
        if host.is_empty() {
            continue;
        }
        // exp=0 表示历史无过期字段的条目；其余过期时间最远不超过 7 天，
        // 更远的时间戳只可能是并发写坏行拼出来的脏值（如两行粘成 20 位数），丢弃。
        if exp != 0 && (exp < now || exp > now.saturating_add(604_800)) {
            continue;
        }
        let h = host.trim_end_matches('.').to_ascii_lowercase();
        if !h.is_empty() && !out.iter().any(|s| s == &h) {
            out.push(h);
        }
    }
    out
}

/// 广告承载域目录下所有文件的域名集合（与 Go `ad_hold_dir` 同口径）。
fn load_ad_hold(dir: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let Ok(rd) = std::fs::read_dir(dir) else {
        return out;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if !p.is_file() {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&p) else {
            continue;
        };
        for line in text.lines() {
            let v = line.split('#').next().unwrap_or("").trim();
            if v.is_empty() || v.starts_with('!') || v.starts_with('[') {
                continue;
            }
            // 兼容 hosts / dnsmasq 风格：取最后一个字段作为域名
            let host = v.split_whitespace().last().unwrap_or("").trim_end_matches('.');
            let h = host.trim_start_matches("*.").to_ascii_lowercase();
            if !h.is_empty() && h.contains('.') && !out.iter().any(|s| s == &h) {
                out.push(h);
            }
        }
    }
    out
}

/// CNAME 共享表汇总：每 15 秒把 `<dir>/cname-*.json` 合成一张 host → 尾目标表。
/// 跨实例的 DNS 查询与 HTTP 请求可能落在不同进程，所以必须走文件而不是进程内结构。
fn spawn_cname_loader(dir: String) {
    let map: Arc<RwLock<HashMap<String, String>>> = Arc::new(RwLock::new(HashMap::new()));
    let _ = CNAME_ALIASES.set(map.clone());
    tokio::spawn(async move {
        loop {
            let mut merged: HashMap<String, String> = HashMap::new();
            if let Ok(rd) = std::fs::read_dir(&dir) {
                for ent in rd.flatten() {
                    let name = ent.file_name().to_string_lossy().to_string();
                    if !name.starts_with("cname-") || !name.ends_with(".json") {
                        continue;
                    }
                    let Ok(text) = std::fs::read_to_string(ent.path()) else {
                        continue;
                    };
                    let Ok(doc) = serde_json::from_str::<serde_json::Value>(&text) else {
                        continue;
                    };
                    if let Some(obj) = doc.get("aliases").and_then(|v| v.as_object()) {
                        for (k, v) in obj {
                            if let Some(target) = v.as_str() {
                                if !target.is_empty() {
                                    merged.insert(k.clone(), target.to_string());
                                }
                            }
                        }
                    }
                }
            }
            if !merged.is_empty() {
                if let Ok(mut w) = map.write() {
                    *w = merged;
                }
            }
            tokio::time::sleep(Duration::from_secs(15)).await;
        }
    });
}

/// 取某 host 的 CNAME 尾目标，用于 `match_request_cnames` 的别名匹配。
fn cname_alias(host: &str) -> Option<String> {
    let map = CNAME_ALIASES.get()?;
    let g = map.read().ok()?;
    g.get(&host.trim_end_matches('.').to_ascii_lowercase()).cloned()
}

/// 读取纯域名清单：支持 `||host^`（adblock 语法）、`0.0.0.0 host`（hosts）、
/// 以及纯 `host` 行；`#`/`!` 开头为注释。SNI 表只接受精确 host。
fn load_host_list(path: &str) -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        let raw = line.split('#').next().unwrap_or("").trim();
        if raw.is_empty() || raw.starts_with('!') || raw.starts_with('[') {
            continue;
        }
        let mut v = raw.trim();
        if let Some(rest) = v.strip_prefix("||") {
            v = rest.trim_end_matches('^').trim();
        } else if v.starts_with('|') {
            v = v.trim_matches('|');
        }
        // hosts 风格：`0.0.0.0 host` / `127.0.0.1 host`
        if v.split_whitespace().count() > 1 {
            v = v.split_whitespace().last().unwrap_or("");
        }
        let h = v.trim_end_matches('.').to_ascii_lowercase();
        if h.is_empty() || !h.contains('.') || h.len() > 253 {
            continue;
        }
        if !out.iter().any(|s| s == &h) {
            out.push(h);
        }
    }
    out
}

/// 每 30 秒检查名单/学习表变化，变化则原子重建直通集合。
/// 压缩学习表：去掉过期条目、同一 host 只保留最大 exp 一行，原子重写。
/// Go policy 的 `refreshLearnedLocked` 用 offset 增量读，读到“文件变短”会从 0 重读，
/// 所以这里 rename 原子替换是安全的；并发 append 到旧 inode 的极小概率丢失可接受（会再学一次）。
fn compact_learned(path: &str) {
    if path.is_empty() {
        return;
    }
    let Ok(text) = std::fs::read_to_string(path) else {
        return;
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut seen: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
    let mut order: Vec<String> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (exp, host) = match line.split_once('\t') {
            Some((a, b)) => (a.trim().parse::<u64>().unwrap_or(0), b.trim()),
            None => (0, line),
        };
        if host.is_empty() {
            continue;
        }
        // 过期，或时间戳超过 7 天上限（多实例并发追加曾把两行粘在一起，
        // 拼出 20 位的时间戳和两个域名粘成一行）→ 直接丢弃，别让脏行永久留在表里。
        if exp != 0 && (exp < now || exp > now.saturating_add(604_800)) {
            continue;
        }
        let h = host.trim_end_matches('.').to_ascii_lowercase();
        if h.is_empty() || h.len() > 253 || !h.contains('.') {
            continue;
        }
        // 合法域名只含 a-z0-9.-_，且每个标签不超过 63 字符；
        // 粘行会出现超长标签或非法字符。
        if !h.bytes().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.' || c == b'-' || c == b'_'
        }) {
            continue;
        }
        if h.split('.').any(|l| {
            l.is_empty()
                || l.len() > 63
                || l.starts_with('-')
                || l.ends_with('-')
        }) {
            continue;
        }
        if let Some(cur) = seen.get_mut(&h) {
            if exp > *cur {
                *cur = exp;
            }
        } else {
            seen.insert(h.clone(), exp);
            order.push(h);
        }
    }
    let mut out = String::with_capacity(text.len());
    for h in order {
        match seen.get(&h) {
            Some(&exp) if exp > 0 => out.push_str(&format!("{exp}\t{h}\n")),
            _ => out.push_str(&format!("{h}\n")),
        }
    }
    if out == text {
        return; // 无变化，不碰文件（避免无谓 mtime 抖动触发两端重读）
    }
    let tmp = format!("{path}.compact");
    if std::fs::write(&tmp, &out).is_ok() {
        if std::fs::rename(&tmp, path).is_ok() {
            eprintln!("netsanitizer-edge: learned.tsv compacted {} -> {} lines", text.lines().count(), out.lines().count());
        } else {
            let _ = std::fs::remove_file(&tmp);
        }
    }
}

fn spawn_passthrough_reload(state: std::sync::Weak<State>, list_path: String, learn_path: String) {
    std::thread::spawn(move || {
        let stamp = |p: &str| -> u64 {
            std::fs::metadata(p)
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0)
        };
        let mut last = (stamp(&list_path), stamp(&learn_path));
        let mut tick: u32 = 0;
        loop {
            std::thread::sleep(std::time::Duration::from_secs(30));
            tick = tick.wrapping_add(1);
            let now = (stamp(&list_path), stamp(&learn_path));
            // 文件变了立刻重建；否则每 5 分钟重建一次，把过期的学习条目清掉。
            if now == last && tick % 10 != 0 {
                continue;
            }
            last = now;
            let Some(st) = state.upgrade() else { return };
            let mut fresh = load_passthrough(&list_path);
            let learned = load_learned(&learn_path);
            st.learned_count
                .store(learned.len() as u64, Ordering::Relaxed);
            for h in learned {
                if !fresh.iter().any(|s| s == &h) {
                    fresh.push(h);
                }
            }
            {
                let mut cur = match st.passthrough.write() {
                    Ok(v) => v,
                    Err(e) => e.into_inner(),
                };
                // 学习表不可读（例如只读根文件系统）时保留内存态，不因重建丢条目。
                if !learn_path.is_empty() && !std::path::Path::new(&learn_path).exists() {
                    for h in cur.iter() {
                        if !fresh.iter().any(|s| s == h) {
                            fresh.push(h.clone());
                        }
                    }
                }
                *cur = fresh;
            }
            // 每 10 分钟压缩一次：去重 + 清过期，防止 learned.tsv 无限膨胀。
            if tick % 20 == 0 {
                compact_learned(&learn_path);
            }
        }
    });
}

fn send_fd(path: &str, fd: RawFd) -> std::io::Result<()> {
    use std::os::unix::net::UnixStream;

    let sock = UnixStream::connect(path)?;
    let byte = [b'D'];
    let mut iov = [IoSlice::new(&byte)];
    let mut control = [0u8; 64];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = iov.as_mut_ptr() as *mut libc::iovec;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen =
        unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as _) as _ };
    let cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    if cmsg.is_null() {
        return Err(std::io::Error::new(std::io::ErrorKind::Other, "cmsg null"));
    }
    unsafe {
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as _) as _;
        *(libc::CMSG_DATA(cmsg) as *mut RawFd) = fd;
        let n = libc::sendmsg(sock.as_raw_fd(), &msg, 0);
        if n < 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

fn delegate_fd_to_go(state: &State, fd: RawFd) -> Result<(), BoxError> {
    let Some(path) = state.go_fallback.as_deref() else {
        return Err("go fallback not configured".into());
    };
    send_fd(path, fd)?;
    Ok(())
}

#[derive(Default)]
struct HelloInfo {
    sni: Option<String>,
    ech: bool,
    ecdsa_ok: bool,
    has_sigalg: bool,
}

async fn peek_hello(stream: &TcpStream) -> Option<HelloInfo> {
    let mut buf = [0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(2), stream.peek(&mut buf))
        .await
        .ok()?
        .ok()?;
    parse_client_hello(&buf[..n])
}

fn u16_at(b: &[u8], p: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(p)?, *b.get(p + 1)?]))
}

fn parse_client_hello(b: &[u8]) -> Option<HelloInfo> {
    if b.len() < 5 || b[0] != 0x16 {
        return None;
    }
    let mut p = 5usize;
    if *b.get(p)? != 0x01 {
        return None;
    }
    p = p.checked_add(4)?; // handshake type + length
    p = p.checked_add(2 + 32)?; // client version + random
    let sid_len = *b.get(p)? as usize;
    p = p.checked_add(1 + sid_len)?;
    let cs_len = u16_at(b, p)? as usize;
    p = p.checked_add(2 + cs_len)?;
    let comp_len = *b.get(p)? as usize;
    p = p.checked_add(1 + comp_len)?;
    let ext_total = u16_at(b, p)? as usize;
    p = p.checked_add(2)?;
    let end = p.checked_add(ext_total)?.min(b.len());
    let mut info = HelloInfo::default();
    while p + 4 <= end {
        let et = u16_at(b, p)?;
        let el = u16_at(b, p + 2)? as usize;
        p = p.checked_add(4)?;
        let next = p.checked_add(el)?;
        if next > end {
            break;
        }
        match et {
            0 => {
                let d = &b[p..next];
                if let Some(list_len) = u16_at(d, 0) {
                    if list_len as usize + 2 <= d.len() && *d.get(2)? == 0 {
                        if let Some(nlen) = u16_at(d, 3) {
                            if 5 + nlen as usize <= d.len() {
                                if let Ok(s) = std::str::from_utf8(&d[5..5 + nlen as usize]) {
                                    info.sni =
                                        Some(s.trim_end_matches('.').to_ascii_lowercase());
                                }
                            }
                        }
                    }
                }
            }
            // encrypted_client_hello
            0xfe0d => info.ech = true,
            // signature_algorithms：Rust 叶证书固定 ECDSA P-256，只认
            // ecdsa_secp256r1_sha256(0x0403)；其它算法集合交给 Go。
            0x000d => {
                info.has_sigalg = true;
                let d = &b[p..next];
                if let Some(list_len) = u16_at(d, 0) {
                    let mut q = 2usize;
                    let stop = (2 + list_len as usize).min(d.len());
                    while q + 2 <= stop {
                        if u16_at(d, q) == Some(0x0403) {
                            info.ecdsa_ok = true;
                        }
                        q += 2;
                    }
                }
            }
            _ => {}
        }
        p = next;
    }
    // 没有 signature_algorithms 的老客户端默认 RSA/SHA1，交给 Go 更安全。
    if !info.has_sigalg {
        info.ecdsa_ok = false;
    }
    Some(info)
}

/// 直通（不 MITM）也要走统一出口策略。
///
/// 之前这里裸 `TcpStream::connect(orig)`：上游代理开着时，国外直通流量既不吃代理
/// 也吃不到回退，只能等内核超时（2026-12-26 实测 content-autofill/inputtools 的
/// Google v6 段 `Operation timed out` 126 次）。
async fn splice_passthrough(
    mut client: TcpStream,
    orig: SocketAddr,
    host: &str,
    state: &State,
) -> Result<(), BoxError> {
    let (mut upstream, _via) = upstream::connect(
        state.proxy.as_ref(),
        state.upstream_fallback,
        orig,
        host,
        orig.port(),
    )
    .await?;
    copy_bidirectional(&mut client, &mut upstream).await?;
    Ok(())
}

/// 绑定透明代理监听 socket。
///
/// `reuse_port=true` 时在同端口上再绑多个 socket（SO_REUSEPORT），内核按
/// 四元组哈希把新连接分给不同 socket，配置为“多实例接收面”但共享规则集。
fn bind_transparent(addr: &str, reuse_port: bool) -> Result<TcpListener, BoxError> {
    let sa: SocketAddr = addr.parse().map_err(|e| format!("listen {addr}: {e}"))?;
    let domain = if sa.is_ipv6() { Domain::IPV6 } else { Domain::IPV4 };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    // 必须在 bind 之前设置；OpenWrt 内核与 Go 侧 -reuseport 同口径。
    #[cfg(target_os = "linux")]
    if reuse_port {
        socket.set_reuse_port(true)?;
    }
    #[cfg(target_os = "linux")]
    if let Err(e) = set_transparent(&socket, sa.is_ipv6()) {
        eprintln!("netsanitizer-edge: IP_TRANSPARENT unavailable ({e}); continuing without it (test mode only)");
    }
    #[cfg(not(target_os = "linux"))]
    let _ = reuse_port;
    socket.set_nonblocking(true)?;
    socket.bind(&sa.into())?;
    socket.listen(1024)?;
    let std_listener: std::net::TcpListener = socket.into();
    Ok(TcpListener::from_std(std_listener)?)
}

/// 按分片数绑定多个 TCP listener；分片失败时退化为单 listener，不让整机失联。
///
/// `always_reuse` 为真时即使只有 1 个 listener 也设 SO_REUSEPORT：多进程实例
/// （`--instances > 1`）每个进程只留 1 个 listener，但同端口必须全部带
/// SO_REUSEPORT 才能共存，否则第二个进程直接 `Address in use`（2026-12-27 实测）。
fn bind_transparent_shards(
    addr: &str,
    shards: usize,
    always_reuse: bool,
) -> Result<Vec<TcpListener>, BoxError> {
    let want = shards.max(1);
    let mut out = Vec::with_capacity(want);
    out.push(bind_transparent(addr, always_reuse || want > 1)?);
    for i in 1..want {
        match bind_transparent(addr, true) {
            Ok(l) => out.push(l),
            Err(e) => {
                eprintln!(
                    "netsanitizer-edge: socket shard {i}/{want} failed ({e}); keeping {} shard(s)",
                    out.len()
                );
                break;
            }
        }
    }
    Ok(out)
}

#[cfg(target_os = "linux")]
fn set_transparent(socket: &Socket, ipv6: bool) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    let fd = socket.as_raw_fd();
    let one: libc::c_int = 1;
    let (level, opt) = if ipv6 {
        (libc::IPPROTO_IPV6, 75) // IPV6_TRANSPARENT
    } else {
        (libc::IPPROTO_IP, 19) // IP_TRANSPARENT
    };
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            opt,
            &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}


async fn serve_h3(endpoint: QuicEndpoint, state: Arc<State>) {
    loop {
        let Some(incoming) = endpoint.accept().await else { break };
        let state = state.clone();
        tokio::spawn(H3_HANDSHAKE_SNI.scope(
            std::cell::RefCell::new(None),
            async move {
            let peer = incoming.remote_address();
            let conn = match incoming.await {
                Ok(v) => {
                    state.h3.conns.fetch_add(1, Ordering::Relaxed);
                    v
                }
                Err(e) => {
                    state.h3.handshake_failed.fetch_add(1, Ordering::Relaxed);
                    let msg = e.to_string();
                    if let Ok(mut reason) = state.h3.last_reason.lock() {
                        *reason = format!("accept: {e}");
                    }
                    // 预解析拿到的 SNI：客户端拒绝我们的证书（浏览器不接受本地 CA
                    // 的 QUIC 证书，属客户端策略）时，只对 QUIC 侧做 10 分钟快速拒绝。
                    // 千万不能写 learned.tsv 学成 TCP 直通 —— 那正好把主文档站整站
                    // 踢出净化（HTML 删除/CSS/scriptlet/domguard 全部失效）。
                    let sni_hint = H3_HANDSHAKE_SNI
                        .try_with(|s| s.borrow().clone())
                        .ok()
                        .flatten();
                    let mut first = false;
                    if let Some(host) = sni_hint {
                        if msg.contains("certificate")
                            || msg.contains("CERTIFICATE_VERIFY_FAILED")
                            || msg.contains("alert")
                        {
                            first = state.note_h3_reject(&host);
                        }
                    }
                    // 同一 SNI 反复失败只打一次日志，其余靠 h3_handshake_failed 计数。
                    if first || !msg.contains("certificate") {
                        eprintln!("netsanitizer-edge: h3 accept: {e}");
                    }
                    return;
                }
            };
            // 拿到 ClientHello 的 SNI 写进状态：UDP 是 `redirect` 不是 tproxy，
            // 连接上没有“原始目的地址”，SNI 是唯一能说明这条 QUIC 要访问谁的线索。
            let sni = quinn_sni(&conn);
            let quic = h3_quinn::Connection::new(conn);
            if let Ok(mut v) = state.h3.last_sni.lock() {
                *v = sni.clone();
            }
            let mut server = match h3::server::builder().build(quic).await {
                Ok(v) => v,
                Err(e) => {
                    state.h3.errors.fetch_add(1, Ordering::Relaxed);
                    if let Ok(mut reason) = state.h3.last_reason.lock() {
                        *reason = format!("handshake: {e}");
                    }
                    eprintln!("netsanitizer-edge: h3 handshake: {e}");
                    return;
                }
            };
            let mut served = 0u32;
            loop {
                // 握手成功但客户端迟迟不发请求的连接：旧逻辑一直等到对端 idle
                // 超时（Chrome 侧 30s 左右），日志里只留下一条无主的 `Timeout`。
                // 首次请求给 6s 早断并单独计数，之后的复用连接按 180s 空闲算。
                let wait = if served == 0 {
                    Duration::from_secs(6)
                } else {
                    Duration::from_secs(180)
                };
                match tokio::time::timeout(wait, server.accept()).await {
                    Err(_) => {
                        if served == 0 {
                            state.h3.no_request.fetch_add(1, Ordering::Relaxed);
                            if let Ok(mut m) = state.h3.no_req_by_sni.lock() {
                                const CAP: usize = 256;
                                if m.len() < CAP || m.contains_key(&sni) {
                                    *m.entry(sni.clone()).or_insert(0) += 1;
                                }
                            }
                            if let Ok(mut r) = state.h3.last_reason.lock() {
                                *r = format!("no request in {wait:?} sni={sni}");
                            }
                            eprintln!("netsanitizer-edge: h3 no-request {peer} sni={sni}");
                        }
                        break;
                    }
                    Ok(Ok(Some(resolver))) => {
                        served += 1;
                        let state = state.clone();
                        let sni_task = sni.clone();
                        tokio::spawn(async move {
                            handle_h3_request(resolver, state, peer, &sni_task).await;
                        });
                    }
                    Ok(Ok(None)) => break,
                    Ok(Err(e)) => {
                        // 客户端用完连接会发 H3_NO_ERROR / 直接关闭，这是正常收尾；
                        // 旧逻辑把它们记进 h3_errors，导致错误率虚高、真实故障被淹没。
                        let msg = e.to_string();
                        let benign = msg.contains("H3_NO_ERROR")
                            || msg.contains("NO_ERROR")
                            || msg.contains("closed by peer")
                            || msg.contains("LocallyClosed")
                            || msg.contains("ConnectionClosed");
                        if benign {
                            if let Ok(mut reason) = state.h3.last_reason.lock() {
                                *reason = format!("close: {msg} sni={sni}");
                            }
                        } else {
                            state.h3.errors.fetch_add(1, Ordering::Relaxed);
                            if let Ok(mut reason) = state.h3.last_reason.lock() {
                                *reason = format!("accept: {msg} sni={sni}");
                            }
                            eprintln!(
                                "netsanitizer-edge: h3 request: {msg} (peer={peer} sni={sni} served={served})"
                            );
                        }
                        break;
                    }
                }
            }
            },
        ));
    }
}

/// QUIC 握手数据里的 SNI（quinn 的 rustls provider 两侧都会填）。
fn quinn_sni(conn: &quinn::Connection) -> String {
    conn.handshake_data()
        .and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .and_then(|d| d.server_name.clone())
        .unwrap_or_default()
}

async fn handle_h3_request(
    resolver: h3::server::RequestResolver<h3_quinn::Connection, Bytes>,
    state: Arc<State>,
    peer: SocketAddr,
    sni: &str,
) {
    let (req, mut stream) = match resolver.resolve_request().await {
        Ok(v) => v,
        Err(e) => {
            eprintln!("netsanitizer-edge: h3 resolve: {e}");
            return;
        }
    };
    let method = req.method().clone();
    let uri = req.uri().clone();
    let mut headers = req.headers().clone();
    apply_privacy_headers(&mut headers);
    let mut body = Vec::new();
    loop {
        match stream.recv_data().await {
            Ok(Some(mut chunk)) => {
                while chunk.has_remaining() {
                    let part = chunk.chunk().to_vec();
                    if body.len().saturating_add(part.len()) > 8 * 1024 * 1024 {
                        let (resp, _) = text_h3(StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
                        let _ = stream.send_response(resp).await;
                        let _ = stream.finish().await;
                        return;
                    }
                    body.extend_from_slice(&part);
                    chunk.advance(part.len());
                }
            }
            Ok(None) => break,
            Err(e) => {
                eprintln!("netsanitizer-edge: h3 body: {e}");
                return;
            }
        }
    }

    let (mut resp, out) = proxy_h3(method, uri, headers, body, &state, peer).await;
    sanitize_h3_response(&mut resp);
    if let Err(e) = stream.send_response(resp).await {
        eprintln!("netsanitizer-edge: h3 send response: {e}");
        return;
    }
    match out {
        H3Body::Buffered(data) => {
            if !data.is_empty() {
                if let Err(e) = stream.send_data(data).await {
                    eprintln!("netsanitizer-edge: h3 send body: {e}");
                    return;
                }
            }
        }
        H3Body::Pass { prefix, stream: mut up } => {
            if !prefix.is_empty() {
                if let Err(e) = stream.send_data(prefix).await {
                    eprintln!("netsanitizer-edge: h3 send body: {e}");
                    return;
                }
            }
            loop {
                match up.recv_data().await {
                    Ok(Some(mut chunk)) => {
                        let data = chunk.copy_to_bytes(chunk.remaining());
                        if data.is_empty() {
                            continue;
                        }
                        if let Err(e) = stream.send_data(data).await {
                            eprintln!("netsanitizer-edge: h3 stream body: {e}");
                            return;
                        }
                    }
                    Ok(None) => break,
                    Err(e) => {
                        eprintln!("netsanitizer-edge: h3 upstream body: {e}");
                        return;
                    }
                }
            }
        }
        H3Body::Fallback(mut body) => loop {
            match body.frame().await {
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        if data.is_empty() {
                            continue;
                        }
                        if let Err(e) = stream.send_data(data).await {
                            eprintln!("netsanitizer-edge: h3 fallback stream: {e}");
                            return;
                        }
                    }
                }
                Some(Err(e)) => {
                    eprintln!("netsanitizer-edge: h3 fallback body: {e}");
                    return;
                }
                None => break,
            }
        },
    }
    let _ = stream.finish().await;
    state.h3.request_done.fetch_add(1, Ordering::Relaxed);
    let _ = sni;
}

async fn proxy_h3(
    method: Method,
    uri: Uri,
    mut headers: HeaderMap,
    body: Vec<u8>,
    state: &State,
    peer: SocketAddr,
) -> (Response<()>, H3Body) {
    let started = Instant::now();
    let client = peer.ip().to_string();
    state.h3.requests.fetch_add(1, Ordering::Relaxed);
    state.counters.total_urls.fetch_add(1, Ordering::Relaxed);
    let host_header = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .unwrap_or_default();
    let host = uri
        .authority()
        .map(|a| a.to_string())
        .unwrap_or(host_header);
    let (host, _) = split_host(&host);
    if host.is_empty() {
        let (resp, data) = text_h3(StatusCode::BAD_REQUEST, "missing :authority");
        return (resp, H3Body::Buffered(data));
    }
    let mut path = uri
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/")
        .to_string();
    let raw_url = format!("https://{host}{path}");
    if path.starts_with("/.well-known/netsanitizer-page/event") {
        return page_event_h3(&method, &uri, state, &host, &body);
    }
    if path.split('?').next().unwrap_or("") == assistant::PATH {
        let token = headers
            .get(HeaderName::from_static("x-netsanitizer-token"))
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let (code, text) = state.assistant.handle(method.as_str(), token, &body);
        return assistant_h3_reply(code, &text);
    }
    let referer = headers
        .get(header::REFERER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    // 同 H1/H2 路径：无 Referer 时页面域留空，不默认成请求 host。
    let page_host = host_from_url(&referer).unwrap_or_default();
    let sec_site = headers
        .get(HeaderName::from_static("sec-fetch-site"))
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let dest = headers
        .get(HeaderName::from_static("sec-fetch-dest"))
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let mut go_ctx = GoCtx {
        host: host.clone(),
        url: raw_url.clone(),
        method: method.as_str().to_string(),
        dest,
        referer: referer.clone(),
        page_host,
        sec_site,
    };
    let mut go_flags = 0u8;
    let mut go_strip_cookie = false;

    // H3 与 TCP 同一口径：文档导航/静态资源不吃 DFI host 封禁。
    let h3_accept = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    if !dfi_document_bypass(&go_ctx.dest, &path, &h3_accept) {
        if let Some(e) = state.dfi_blocks.lookup(&host) {
            state.counters.dfi_block_hits.fetch_add(1, Ordering::Relaxed);
            state.counters.block.fetch_add(1, Ordering::Relaxed);
            state.counters.blocked_urls.fetch_add(1, Ordering::Relaxed);
            let rule = if e.class.is_empty() { "dfi".to_string() } else { format!("dfi:{}", e.class) };
            record_dfi_hit(state, &client, &host, &raw_url, &rule);
            let timing = RequestTiming::default();
            record_trace(state, &client, "HTTP/3", &host, &raw_url, "block", &rule, started, 0.0, &timing);
            let html = format!(
                "<!doctype html><html><head><meta charset=\"utf-8\"><title>NetSanitizer 已拦截</title></head>\
                 <body style=\"font-family:system-ui;margin:3rem\"><h2>NetSanitizer 已拦截</h2>\
                 <p>域名：{host}</p><p>规则：{rule}</p><p>Rust 边缘 · HTTP/3 · DFI</p></body></html>"
            );
            return (
                Response::builder()
                    .status(StatusCode::FORBIDDEN)
                    .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
                    .body(())
                    .unwrap(),
                H3Body::Buffered(Bytes::from(html)),
            );
        }
    }

    let match_started = Instant::now();
    let alias = cname_alias(&host);
    let aliases: Vec<String> = alias.iter().cloned().collect();
    let hit = state
        .rules
        .match_request_cnames(&host, &raw_url, "", &referer, method.as_str(), &aliases);
    let match_ms = match_started.elapsed().as_secs_f64() * 1000.0;
    let mut timing = RequestTiming::default();
    if !hit.redirect.is_empty() {
        state.counters.block.fetch_add(1, Ordering::Relaxed);
        state.counters.blocked_urls.fetch_add(1, Ordering::Relaxed);
        let rule = if hit.rule.is_empty() { "redirect".to_string() } else { hit.rule.to_string() };
        record_hit(state, &client, &host, &raw_url, &rule, "redirect");
        record_trace(state, &client, "HTTP/3", &host, &raw_url, "redirect", &rule, started, match_ms, &timing);
        return redirect_response_h3(&hit.redirect);
    }
    if hit.block {
        if let Some(kind) = anti_surrogate(state, &host, &raw_url, &go_ctx.dest) {
            let rule = format!("anti-surrogate:{kind}");
            record_hit(state, &client, &host, &raw_url, &rule, "anti");
            record_trace(state, &client, "HTTP/3", &host, &raw_url, "surrogate", &rule, started, match_ms, &timing);
            state.page.record(pageguard::Event {
                typ: "anti".into(),
                kind: "surrogate".into(),
                host: host.clone(),
                url: raw_url.clone(),
                detail: kind.to_string(),
                ..Default::default()
            });
            let js = pageguard::surrogate(kind).to_string();
            return (
                Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "application/javascript; charset=utf-8")
                    .header(header::CACHE_CONTROL, "no-store")
                    .header(header::CONTENT_LENGTH, js.len().to_string())
                    .body(())
                    .expect("h3 surrogate response"),
                H3Body::Buffered(Bytes::from(js)),
            );
        }
        state.counters.block.fetch_add(1, Ordering::Relaxed);
        state.counters.blocked_urls.fetch_add(1, Ordering::Relaxed);
        let rule = if hit.rule.is_empty() { "rule".to_string() } else { hit.rule.to_string() };
        record_hit(state, &client, &host, &raw_url, &rule, "rule");
        record_trace(state, &client, "HTTP/3", &host, &raw_url, "block", &rule, started, match_ms, &timing);
        let html = format!(
            "<!doctype html><html><head><meta charset=\"utf-8\"><title>NetSanitizer 已拦截</title></head>\
             <body style=\"font-family:system-ui;margin:3rem\"><h2>NetSanitizer 已拦截</h2>\
             <p>域名：{host}</p><p>规则：{rule}</p><p>Rust 边缘 · HTTP/3</p></body></html>"
        );
        return (
            Response::builder()
                .status(StatusCode::FORBIDDEN)
                .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
                .body(())
                .expect("h3 block response"),
            H3Body::Buffered(Bytes::from(html)),
        );
    }

    apply_request_header_actions(&mut headers, &hit);
    path = rewrite_path_query(&path, &hit.remove_params);
    if let Some(socket) = state.go_action_socket.as_deref() {
        let need = hit.url_transform.is_some() || state.go_block_3p;
        if need {
            let cookie = headers
                .get(header::COOKIE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            if let Some(r) = go_request_action(socket, &go_ctx, &cookie).await {
                go_flags = r.flags;
                go_strip_cookie = r.strip_cookie;
                if !r.url.is_empty() && r.url != go_ctx.url {
                    if let Ok(u) = url::Url::parse(&r.url) {
                        path = u.path().to_string();
                        if let Some(q) = u.query() {
                            path.push('?');
                            path.push_str(q);
                        }
                        go_ctx.url = r.url.clone();
                    }
                }
                if go_strip_cookie {
                    headers.remove(header::COOKIE);
                } else if !cookie.is_empty() && r.cookie != cookie {
                    if r.cookie.is_empty() {
                        headers.remove(header::COOKIE);
                    } else if let Ok(v) = HeaderValue::from_str(&r.cookie) {
                        headers.insert(header::COOKIE, v);
                    }
                }
            }
        }
    }
    // 直通名单在 TCP 路径上是在 MITM 之前判的；H3 没有“先看 SNI 再决定要不要
    // 终止”的机会（QUIC 已经握手完成），只能在改写阶段退化成“只转发不改写”，
    // 至少不会把 mTLS/证书固定站点改坏。命中数单独计量，便于判断是否要彻底
    // 关闭 H3 入站。
    let host_passthrough = state.is_passthrough(&host);
    if host_passthrough {
        state.h3.passthrough.fetch_add(1, Ordering::Relaxed);
    }
    let h3_try = h3_forward(
        method.clone(),
        &host,
        &path,
        headers.clone(),
        body.clone(),
        state,
        &mut timing,
    )
    .await;
    let result = match h3_try {
        Ok((resp, out)) => match out {
            H3Body::Buffered(data) => {
                if host_passthrough {
                    (resp, H3Body::Buffered(data))
                } else {
                    let (resp, data) = transform_h3(resp, data, &host, state, &hit, &go_ctx, go_flags, go_strip_cookie, &mut timing).await;
                    (resp, H3Body::Buffered(data))
                }
            }
            pass => (resp, pass),
        },
        Err(e) => {
            // 上游 H3 建连/请求失败：先记"可恢复失败"，回退 h2 成功后这次请求
            // 对客户端仍是 200，不能算进 errors（否则错误率虚高，真故障被淹没）。
            state.h3.upstream_fail.fetch_add(1, Ordering::Relaxed);
            state.h3.fallbacks.fetch_add(1, Ordering::Relaxed);
            if let Ok(mut reason) = state.h3.last_reason.lock() {
                *reason = format!("forward: {e}; fallback=h2");
            }
            eprintln!("netsanitizer-edge: h3 forward {host}: {e}; falling back to h2");
            match h2_fallback(method, &host, &path, headers, body, state, &mut timing).await {
                Ok((resp, out)) => match out {
                    H3Body::Buffered(data) => {
                        if host_passthrough {
                            (resp, H3Body::Buffered(data))
                        } else {
                            let (resp, data) = transform_h3(resp, data, &host, state, &hit, &go_ctx, go_flags, go_strip_cookie, &mut timing).await;
                            (resp, H3Body::Buffered(data))
                        }
                    }
                    other => (resp, other),
                },
                Err(e2) => {
                    // 回退 h2 也失败：这次请求真的挂了（客户端收到 502），
                    // 才是需要报错的 H3 故障。
                    state.counters.errors.fetch_add(1, Ordering::Relaxed);
                    state.counters.err_forward.fetch_add(1, Ordering::Relaxed);
                    state.h3.errors.fetch_add(1, Ordering::Relaxed);
                    state.h3.fallback_failed.fetch_add(1, Ordering::Relaxed);
                    if let Ok(mut reason) = state.h3.last_reason.lock() {
                        *reason = format!("forward: {e}; fallback h2: {e2}");
                    }
                    eprintln!("netsanitizer-edge: h2 fallback {host}: {e2}");
                    let (resp, data) = text_h3(StatusCode::BAD_GATEWAY, &format!("upstream error: {e2}"));
                    (resp, H3Body::Buffered(data))
                }
            }
        }
    };
    record_trace(state, &client, "HTTP/3", &host, &raw_url, "pass", "", started, match_ms, &timing);
    result
}

fn is_transformable(resp: &Response<()>) -> bool {
    if !resp.status().is_success() {
        return false;
    }
    // 压缩体不再一律放行：gzip/deflate/br 我们自己解压后再改写，只有真正没有
    // 解码器的编码（zstd 等）才原样透传。这条以前写成「有 Content-Encoding 就
    // 不缓冲」，导致 H3 上被 CDN 压过的 HTML 整页跳过注入（助手不出现、内置
    // CSS 隐藏不生效），与 h2 路径的判定口径不一致。
    if let Some(ce) = resp
        .headers()
        .get(header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
    {
        if !decodable_encoding(ce) {
            return false;
        }
    }
    let ct = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    ct.contains("text/html")
        || ct.contains("application/xhtml+xml")
        || ct.contains("application/json")
        || ct.contains("+json")
}

async fn h3_forward(
    method: Method,
    host: &str,
    path: &str,
    headers: HeaderMap,
    body: Vec<u8>,
    state: &State,
    timing: &mut RequestTiming,
) -> Result<(Response<()>, H3Body), BoxError> {
    const H3_MAX_BUFFER: usize = 1536 * 1024;
    // 上游 H3 负缓存：该 host 上次建连超时/失败，TTL 内直接跳过 H3 走 h2。
    // 否则每个请求都要白等一个建连超时才回落（实测 www.baidu.com 单请求卡 12s+）。
    const NO_H3_TTL: Duration = Duration::from_secs(600);
    {
        let mut map = state.h3.no_h3.lock().unwrap();
        let now = Instant::now();
        map.retain(|_, exp| *exp > now);
        if map.contains_key(host) {
            state.h3.upstream_skip.fetch_add(1, Ordering::Relaxed);
            return Err("h3-skip: host cached as no-h3".into());
        }
    }
    // H3 上游只能直连源站（UDP 穿不过 http:// CONNECT 代理）。国内 AAAA 常被
    // 家宽 v6 出口拦（Google v6 段实测超时），所以优先 IPv4，失败再试 IPv6。
    let addrs = tokio::net::lookup_host((host, 443)).await?;
    let mut cands: Vec<SocketAddr> = addrs.collect();
    cands.sort_by_key(|a| a.is_ipv6());
    cands.truncate(2);
    let addr = *cands
        .first()
        .ok_or_else(|| format!("resolve {host}:443: no address"))?;

    let bind = if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    let mut endpoint = QuicEndpoint::client(bind.parse()?)?;
    endpoint.set_default_client_config(state.h3_client.clone());
    let connect_started = Instant::now();
    let mut conn = None;
    let mut last_err: BoxError = format!("h3 connect {host}: no candidate").into();
    for cand in cands.iter() {
        let connecting = endpoint.connect(*cand, host)?;
        match tokio::time::timeout(state.h3_upstream_timeout, connecting).await {
            Ok(Ok(c)) => {
                conn = Some(c);
                break;
            }
            Ok(Err(e)) => last_err = format!("h3 connect {host} {cand}: {e}").into(),
            Err(_) => last_err = format!("h3 connect {host} {cand}: timeout").into(),
        }
    }
    let conn = match conn {
        Some(c) => {
            // 建连成功：把可能存在的负缓存清掉。
            state.h3.no_h3.lock().unwrap().remove(host);
            c
        }
        None => {
            // 建连失败（多半是源站没有 H3 / UDP 443 被封）：写负缓存，
            // 之后 TTL 内直接走 h2，不再每个请求白等超时。
            state
                .h3
                .no_h3
                .lock()
                .unwrap()
                .insert(host.to_string(), Instant::now() + NO_H3_TTL);
            return Err(last_err);
        }
    };
    // QUIC 的 TLS 握手包含在 connect 内，单独记到 connect/tls 两列便于与 H1/H2 对读。
    timing.connect_ms = elapsed_ms(connect_started);
    timing.tls_ms = timing.connect_ms;
    let (mut h3_conn, mut sender) = h3::client::new(h3_quinn::Connection::new(conn)).await?;
    tokio::spawn(async move {
        let _ = h3_conn.wait_idle().await;
    });

    let mut out = Request::builder()
        .method(method)
        .uri(format!("https://{host}{path}"))
        .body(())?;
    for (name, value) in headers.iter() {
        if is_hop_header(name.as_str()) || name == header::ACCEPT_ENCODING || name == header::HOST {
            continue;
        }
        out.headers_mut().append(name.clone(), value.clone());
    }
    out.headers_mut()
        .insert(header::ACCEPT_ENCODING, HeaderValue::from_static("identity"));

    let mut stream = sender.send_request(out).await?;
    if !body.is_empty() {
        stream.send_data(Bytes::from(body)).await?;
    }
    stream.finish().await?;
    let ttfb_started = Instant::now();
    let resp = stream.recv_response().await?;
    timing.ttfb_ms = elapsed_ms(ttfb_started);

    // 只有可能被改写的 HTML/JSON 且声明长度不超限时才缓冲；其余直接流式透传，
    // 视频、大文件不会再被整段读进内存。
    let declared = resp
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(usize::MAX);
    if !is_transformable(&resp) || declared > H3_MAX_BUFFER {
        return Ok((resp, H3Body::Pass { prefix: Bytes::new(), stream }));
    }

    let body_started = Instant::now();
    let mut buf: Vec<u8> = Vec::new();
    loop {
        match stream.recv_data().await? {
            Some(mut chunk) => {
                let data = chunk.copy_to_bytes(chunk.remaining());
                if buf.len().saturating_add(data.len()) > H3_MAX_BUFFER {
                    buf.extend_from_slice(&data);
                    timing.body_ms = elapsed_ms(body_started);
                    return Ok((resp, H3Body::Pass { prefix: Bytes::from(buf), stream }));
                }
                buf.extend_from_slice(&data);
            }
            None => {
                timing.body_ms = elapsed_ms(body_started);
                return Ok((resp, H3Body::Buffered(Bytes::from(buf))));
            }
        }
    }
}


/// H3 建连/请求失败时的 HTTP/2 回退：复用同一份请求，改走 TCP/TLS。
async fn h2_fallback(
    method: Method,
    host: &str,
    path: &str,
    headers: HeaderMap,
    body: Vec<u8>,
    state: &State,
    timing: &mut RequestTiming,
) -> Result<(Response<()>, H3Body), BoxError> {
    // H3 回退到 TCP 时同样走统一的出口策略（代理优先 + 回退直连 + 换族）。
    // 地址按 SNI 解析，优先 IPv4：v6 目标交给 upstream::connect 的 v6 分支
    // 自己决定“直连优先”，这里只负责给出一个起始候选。
    let addrs = tokio::net::lookup_host((host, 443)).await?;
    let mut cands: Vec<SocketAddr> = addrs.collect();
    cands.sort_by_key(|a| a.is_ipv6());
    let orig = *cands
        .first()
        .ok_or_else(|| format!("resolve {host}:443: no address"))?;
    let connect_started = Instant::now();
    let (tcp, _) =
        upstream::connect(state.proxy.as_ref(), state.upstream_fallback, orig, host, 443).await?;
    timing.connect_ms = elapsed_ms(connect_started);
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|e| format!("sni {host}: {e}"))?;
    let tls_started = Instant::now();
    let tls = timeout(UPSTREAM_TLS_TIMEOUT, state.client.connect(server_name, tcp))
        .await
        .map_err(|_| -> BoxError {
            format!("tls {host}: handshake timeout {}s", UPSTREAM_TLS_TIMEOUT.as_secs()).into()
        })??;
    timing.tls_ms = elapsed_ms(tls_started);
    let is_h2 = tls
        .get_ref()
        .1
        .alpn_protocol()
        .map(|p| p == b"h2")
        .unwrap_or(false);

    let mut req = Request::builder()
        .method(method)
        .uri(format!("https://{host}{path}"))
        .body(Full::new(Bytes::from(body)))?;
    for (name, value) in headers.iter() {
        if is_hop_header(name.as_str()) || name == header::ACCEPT_ENCODING || name == header::HOST {
            continue;
        }
        req.headers_mut().append(name.clone(), value.clone());
    }
    req.headers_mut()
        .insert(header::ACCEPT_ENCODING, HeaderValue::from_static("identity"));

    let ttfb_started = Instant::now();
    let resp = if is_h2 {
        req.headers_mut().remove(header::HOST);
        *req.version_mut() = hyper::Version::HTTP_2;
        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender.send_request(req).await?
    } else {
        let uri = path.parse::<Uri>().map_err(|e| format!("uri: {e}"))?;
        *req.uri_mut() = uri;
        *req.version_mut() = hyper::Version::HTTP_11;
        if let Ok(v) = HeaderValue::from_str(host) {
            req.headers_mut().insert(header::HOST, v);
        }
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender.send_request(req).await?
    };
    timing.ttfb_ms = elapsed_ms(ttfb_started);

    let (parts, body) = resp.into_parts();
    let head = Response::from_parts(parts, ());
    let boxed = body.map_err(|e| -> BoxError { Box::new(e) }).boxed();
    let body_started = Instant::now();
    let declared_too_big = head
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        .map(|n| n > 1536 * 1024)
        .unwrap_or(false);
    if !is_transformable(&head) || declared_too_big {
        timing.body_ms = elapsed_ms(body_started);
        return Ok((head, H3Body::Fallback(boxed)));
    }
    let data = match collect_limited(boxed, 1536 * 1024).await {
        LimitedBody::Complete(v) => H3Body::Buffered(Bytes::from(v)),
        LimitedBody::TooLarge(rest) => {
            timing.body_ms = elapsed_ms(body_started);
            H3Body::Fallback(rest)
        }
        LimitedBody::Failed(e) => {
            timing.body_ms = elapsed_ms(body_started);
            return Err(e);
        }
    };
    timing.body_ms = elapsed_ms(body_started);
    Ok((head, data))
}

fn text_h3(status: StatusCode, text: &str) -> (Response<()>, Bytes) {
    (
        Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .body(())
            .expect("h3 text response"),
        Bytes::from(text.to_string()),
    )
}

/// QUIC 侧的 ClientHello 预解析闸门：rustls 的 `ResolvesServerCert` 在握手
/// 早期就能拿到 SNI，比"先发我们的证书、等客户端拒证"快一个来回。
/// 命中直通/证书固定学习表的主机直接不返回证书，让握手尽早中止，客户端会
/// 立刻回落 TCP —— TCP 侧是 splice 直通，不碰证书，播放链路就能通。
struct PinnedResolver {
    inner: Arc<LeafOnlyResolver>,
    state: std::sync::Weak<State>,
}

/// QUIC 侧只发送叶证书，不把本地根 CA 塞进证书链。
/// 部分客户端（BoringSSL 系的 Chrome/Edge）在 QUIC 上对"链里带着 trust anchor"
/// 的证书做严格的链构建，会直接报 CERTIFICATE_VERIFY_FAILED(certificate unknown)，
/// 而同样的证书在 TCP 上却能通过。只发叶证书、让客户端从自己的信任库找根，
/// 两种传输就回到同一套验证口径。
struct LeafOnlyResolver {
    inner: Arc<CaIssuer>,
}

impl std::fmt::Debug for LeafOnlyResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LeafOnlyResolver").finish_non_exhaustive()
    }
}

impl ResolvesServerCert for LeafOnlyResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        // 没有 SNI 就没法签出匹配的证书（签 localhost 必然被客户端拒绝），
        // 直接不发证书，让 QUIC 握手立刻失败、客户端回落 TCP。
        hello.server_name()?;
        let ck = self.inner.resolve(hello)?;
        let leaf = ck.cert.first().cloned()?;
        Some(Arc::new(CertifiedKey::new(vec![leaf], ck.key.clone())))
    }
}

impl std::fmt::Debug for PinnedResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PinnedResolver").finish_non_exhaustive()
    }
}

tokio::task_local! {
    /// QUIC 握手阶段由证书解析器写入的 SNI。`quinn::Incoming` 在 `await`
    /// 失败后已被消费，拿不到 SNI，只能在同一个任务里预先记一份。
    static H3_HANDSHAKE_SNI: std::cell::RefCell<Option<String>>;
}

impl ResolvesServerCert for PinnedResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if let Some(host) = hello.server_name() {
            let _ = H3_HANDSHAKE_SNI.try_with(|s| {
                *s.borrow_mut() = Some(host.to_string());
            });
            if let Some(st) = self.state.upgrade() {
                if let Ok(mut v) = st.h3.last_sni.lock() {
                    *v = host.to_string();
                }
                // H3 握手级 SNI 前置阻断：命中广告 host 直接不发证书中止，
                // 客户端 1 RTT 内失败后回落 TCP，再被 handle_conn 的 sni-block 兜底。
                st.counters.sni_total.fetch_add(1, Ordering::Relaxed);
                if st.is_sni_block(host) {
                    st.counters.sni_block_local.fetch_add(1, Ordering::Relaxed);
                    st.h3.pinned_abort.fetch_add(1, Ordering::Relaxed);
                    if let Ok(mut reason) = st.h3.last_reason.lock() {
                        *reason = format!("sni-block {host}");
                    }
                    log_event("sni", "rust", host, &format!("h3://{host}"), "sni-block", "");
                    return None;
                }
                if st.is_passthrough(host) {
                    st.h3.pinned_abort.fetch_add(1, Ordering::Relaxed);
                    if let Ok(mut reason) = st.h3.last_reason.lock() {
                        *reason = format!("pinned-abort {host}");
                    }
                    return None;
                }
                // 刚被客户端拒过证书的 host：10 分钟内不再签发，直接不发证书。
                // 客户端 1 RTT 内失败并回落 TCP，省掉证书签发 + 完整握手的开销。
                if st.h3_is_rejected(host) {
                    st.h3.pinned_abort.fetch_add(1, Ordering::Relaxed);
                    return None;
                }
            }
        }
        self.inner.resolve(hello)
    }
}

fn build_h3_server_config(
    issuer: Arc<CaIssuer>,
    state: &Arc<State>,
) -> Result<quinn::ServerConfig, BoxError> {
    let mut tls = ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(PinnedResolver {
            inner: Arc::new(LeafOnlyResolver { inner: issuer }),
            state: Arc::downgrade(state),
        }));
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls))
        .map_err(|e| format!("h3 server crypto: {e:?}"))?;
    Ok(quinn::ServerConfig::with_crypto(Arc::new(crypto)))
}

fn build_quinn_client_config() -> Result<quinn::ClientConfig, BoxError> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(tls))
        .map_err(|e| format!("h3 client crypto: {e:?}"))?;
    Ok(quinn::ClientConfig::new(Arc::new(crypto)))
}

fn bind_udp_transparent(addr: &str, reuse_port: bool) -> Result<std::net::UdpSocket, BoxError> {
    let sa: SocketAddr = addr.parse().map_err(|e| format!("h3 listen {addr}: {e}"))?;
    let domain = if sa.is_ipv6() { Domain::IPV6 } else { Domain::IPV4 };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    // QUIC 一条连接固定四元组，SO_REUSEPORT 下同一连接始终落到同一个 socket，
    // 不会出现“同一 stream 被两个 endpoint 抢”的乱序问题。
    #[cfg(target_os = "linux")]
    if reuse_port {
        socket.set_reuse_port(true)?;
    }
    #[cfg(target_os = "linux")]
    if let Err(e) = set_transparent(&socket, sa.is_ipv6()) {
        eprintln!("netsanitizer-edge: H3 IP_TRANSPARENT unavailable ({e}); continuing without it (test mode only)");
    }
    #[cfg(not(target_os = "linux"))]
    let _ = reuse_port;
    socket.set_nonblocking(true)?;
    socket.bind(&sa.into())?;
    Ok(socket.into())
}

/// 按分片数绑定多个 UDP socket（H3 握手分散到多个 endpoint）。
/// `always_reuse` 语义同 `bind_transparent_shards`：多进程时单 socket 也必须
/// 带 SO_REUSEPORT，否则第二个进程绑不上 28443。
fn bind_udp_transparent_shards(
    addr: &str,
    shards: usize,
    always_reuse: bool,
) -> Result<Vec<std::net::UdpSocket>, BoxError> {
    let want = shards.max(1);
    let mut out = Vec::with_capacity(want);
    out.push(bind_udp_transparent(addr, always_reuse || want > 1)?);
    for i in 1..want {
        match bind_udp_transparent(addr, true) {
            Ok(s) => out.push(s),
            Err(e) => {
                eprintln!(
                    "netsanitizer-edge: h3 shard {i}/{want} failed ({e}); keeping {} shard(s)",
                    out.len()
                );
                break;
            }
        }
    }
    Ok(out)
}

fn is_hop_header(name: &str) -> bool {
    matches!(
        name,
        "connection"
            | "proxy-connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

fn sanitize_h3_response(resp: &mut Response<()>) {
    let hop: Vec<HeaderName> = resp
        .headers()
        .keys()
        .filter(|n| is_hop_header(n.as_str()))
        .cloned()
        .collect();
    for name in hop {
        resp.headers_mut().remove(&name);
    }
}

fn read_json_file(path: &str) -> Option<serde_json::Value> {
    let data = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&data).ok()
}

fn load_dfi() -> (bool, String, Option<serde_json::Value>, u64, u64, bool) {
    let direct = read_json_file("/tmp/netsanitizer-dfi/status.json");
    if let Some(v) = direct {
        let enabled = v.get("running").and_then(serde_json::Value::as_bool).unwrap_or(true);
        let mode = v
            .get("mode")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("learn")
            .to_string();
        let hits = v
            .get("blocks_emitted")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        let entries = v
            .get("would_block")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        let ready = v
            .get("model_ready")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        return (enabled, mode, Some(v), hits, entries, ready);
    }
    // 兼容 Go 状态文件：DFI 是 Go 进程内嵌的 P1 引擎。
    if let Some(v) = read_json_file("/tmp/netsanitizer-18080.status") {
        let dfi = v.get("dfi").cloned();
        let enabled = v
            .get("dfi_enabled")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(dfi.is_some());
        let mode = v
            .get("dfi_mode")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("learn")
            .to_string();
        let hits = v
            .get("dfi_block_hits")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        let entries = v
            .get("dfi_block_entries")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        let ready = v
            .get("dfi_block_ready")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        return (enabled, mode, dfi, hits, entries, ready);
    }
    (false, "learn".to_string(), None, 0, 0, false)
}

/// 从 block-events.jsonl 尾部取最近 N 条拦截事件（跨引擎：rust / go-quick / dfi）。
/// 概览“最近拦截”不能只读边缘进程内缓冲：判定大量发生在 engine socket / guard / DFI，
/// 只读缓冲会让列表长期停在最后一次边缘命中（表现为“只有早上的记录”）。
fn events_recent(n: usize) -> Vec<edge_status::RecentHit> {
    const PATH: &str = "/tmp/netsanitizer-block-events.jsonl";
    const TAIL_BYTES: u64 = 32 * 1024;
    let Ok(mut f) = std::fs::File::open(PATH) else {
        return Vec::new();
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    if len == 0 {
        return Vec::new();
    }
    let start = len.saturating_sub(TAIL_BYTES);
    if start > 0 {
        use std::io::{Seek, SeekFrom};
        if f.seek(SeekFrom::Start(start)).is_err() {
            return Vec::new();
        }
    }
    use std::io::Read;
    let mut buf = Vec::with_capacity(TAIL_BYTES as usize);
    if f.take(TAIL_BYTES).read_to_end(&mut buf).is_err() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&buf);
    // 事件流只带「时分秒」没有日期，只能靠“比现在更晚”来识别前一天的行，
    // 否则昨天 22:xx 会被当成比今天 18:xx 更新。留 5 分钟容差吸收时钟抖动。
    let hms = |t: &str| -> Option<u32> {
        let mut it = t.split(':');
        let h: u32 = it.next()?.trim().parse().ok()?;
        let m: u32 = it.next()?.trim().parse().ok()?;
        let s: u32 = it.next()?.trim().parse().ok()?;
        if h > 23 || m > 59 || s > 59 {
            return None;
        }
        Some(h * 3600 + m * 60 + s)
    };
    let now_s = hms(&edge_status::hhmmss(edge_status::now_epoch())).unwrap_or(0);
    let mut out: Vec<edge_status::RecentHit> = Vec::new();
    // 按文件顺序（旧→新）收集：跨天时物理顺序仍然正确。
    for line in text.lines() {
        let line = line.trim();
        if !line.starts_with('{') {
            continue; // 尾块第一行可能被截断，跳过
        }
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let s = |k: &str| {
            v.get(k)
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_string()
        };
        let time = s("time");
        match hms(&time) {
            Some(t) if t <= now_s.saturating_add(300) => {}
            _ => continue, // 未来时间=前一天的行，或格式不认识
        }
        out.push(edge_status::RecentHit {
            time,
            host: s("host"),
            url: s("url"),
            rule: s("rule"),
            client: s("client"),
            kind: {
                let k = s("kind");
                if k.is_empty() { "rule".to_string() } else { k }
            },
            engine: {
                let e = s("engine");
                if e.is_empty() { "rust".to_string() } else { e }
            },
        });
    }
    if out.len() > n {
        let drop = out.len() - n;
        out.drain(0..drop);
    }
    out.reverse(); // 最新在上，与前端习惯一致
    out
}

/// 一条候选事件：`age` = 距今秒数（越小越新），用于跨来源合并排序。
type AgedHit = (u64, edge_status::RecentHit);

fn parse_hms(t: &str) -> Option<u64> {
    let mut it = t.split(':');
    let h: u64 = it.next()?.trim().parse().ok()?;
    let m: u64 = it.next()?.trim().parse().ok()?;
    let s: u64 = it.next()?.trim().parse().ok()?;
    if h > 23 || m > 59 || s > 59 {
        return None;
    }
    Some(h * 3600 + m * 60 + s)
}

/// 读 guard.jsonl 尾部的 SNI 层阻断事件。
///
/// guard 用 nft 在内核层直接丢包（ClientHello 里的 SNI 命中即封），连接压根到不了
/// 28080，所以它才是抖音/红果这类「证书固定 + 自建长连接」App 的实际拦截者。
/// 这些事件只写在自己的 guard.jsonl 里，概览此前完全看不到，表现就是
/// 「手机上刷了半天，日志一片空白，像是没拦截」。
fn guard_recent_age(limit: usize) -> Vec<AgedHit> {
    const PATH: &str = "/tmp/netsanitizer-guard/guard.jsonl";
    const TAIL_BYTES: u64 = 256 * 1024;
    let Ok(mut f) = std::fs::File::open(PATH) else {
        return Vec::new();
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    if len == 0 {
        return Vec::new();
    }
    let start = len.saturating_sub(TAIL_BYTES);
    if start > 0 {
        use std::io::{Seek, SeekFrom};
        if f.seek(SeekFrom::Start(start)).is_err() {
            return Vec::new();
        }
    }
    use std::io::Read;
    let mut buf = Vec::with_capacity(TAIL_BYTES as usize);
    if f.take(TAIL_BYTES).read_to_end(&mut buf).is_err() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&buf);
    let now = edge_status::now_epoch();
    let mut out: Vec<AgedHit> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if !line.starts_with('{') {
            continue;
        }
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if v.get("action").and_then(serde_json::Value::as_str) != Some("block") {
            continue;
        }
        let ts = v.get("ts").and_then(serde_json::Value::as_u64).unwrap_or(0) / 1000;
        if ts == 0 {
            continue;
        }
        let sni = v.get("sni").and_then(serde_json::Value::as_str).unwrap_or("").to_string();
        if sni.is_empty() {
            continue;
        }
        out.push((
            now.saturating_sub(ts),
            edge_status::RecentHit {
                time: edge_status::hhmmss(ts),
                host: sni.clone(),
                url: format!("tls://{sni}"),
                rule: v
                    .get("rule")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("sni-block")
                    .to_string(),
                client: v
                    .get("client")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                kind: "sni".to_string(),
                engine: "guard".to_string(),
            },
        ));
    }
    if out.len() > limit {
        let drop = out.len() - limit;
        out.drain(0..drop);
    }
    out
}

/// 概览「最近拦截」：合并 block-events.jsonl（DNS/规则/DFI/Go）与 guard.jsonl（SNI 内核阻断），
/// 按时间倒序取前 n 条。同一域名只保留最新一条，否则抖音这类高频域会把整张表刷成同一行。
fn recent_hits(n: usize) -> Vec<edge_status::RecentHit> {
    let now_s = parse_hms(&edge_status::hhmmss(edge_status::now_epoch())).unwrap_or(0);
    let mut all: Vec<AgedHit> = Vec::new();
    for h in events_recent(80) {
        if let Some(t) = parse_hms(&h.time) {
            // 模运算天然处理跨天：昨天的 22:xx 得到接近 24h 的 age，排在今天之后。
            all.push(((now_s + 86400 - t) % 86400, h));
        }
    }
    all.extend(guard_recent_age(80));
    all.sort_by_key(|(age, _)| *age);

    // DNS/SNI 事件量远大于内容层，纯按时间截断会把 DOM/HTML/CSS 的删除动作
    // 彻底挤出榜单，用户就「看不到净化引擎干活」。先给内容层按类型保底
    // QUOTA 条，再按时间补满，最后整体按时间排序，保证既有保底又是时间序。
    const QUOTA: usize = 3;
    const CONTENT_KINDS: [&str; 4] = ["dom", "html", "css", "semantic"];
    let mut seen: std::collections::HashSet<(String, String)> = std::collections::HashSet::new();
    let mut taken = vec![false; all.len()];
    let mut picked: Vec<usize> = Vec::with_capacity(n);
    for k in CONTENT_KINDS {
        let mut c = 0usize;
        for (i, (_, hit)) in all.iter().enumerate() {
            if c >= QUOTA {
                break;
            }
            if hit.kind != k {
                continue;
            }
            if seen.insert((hit.host.clone(), hit.kind.clone())) {
                taken[i] = true;
                picked.push(i);
                c += 1;
            }
        }
    }
    for (i, (_, hit)) in all.iter().enumerate() {
        if picked.len() >= n {
            break;
        }
        if taken[i] {
            continue;
        }
        if seen.insert((hit.host.clone(), hit.kind.clone())) {
            picked.push(i);
        }
    }
    picked.sort_by_key(|i| all[*i].0);
    picked
        .into_iter()
        .take(n)
        .map(|i| all[i].1.clone())
        .collect()
}

/// 概览「语义过滤」卡片右侧的明细：最近 N 条语义删除动作。
///
/// 这里原先直接写 `Vec::new()`，语义引擎即便删了节点，面板明细也永远是空数组，
/// 加上 Go 那侧 OVERLAY 的空数组覆盖，用户只能得出"没生效"的结论。
fn semantic_recent_list(n: usize) -> Vec<serde_json::Value> {
    events_recent(120)
        .into_iter()
        .filter(|h| h.kind == "semantic")
        .take(n)
        .map(|h| {
            serde_json::json!({
                "time": h.time,
                "host": h.host,
                "url": h.url,
                "rule": h.rule,
                "engine": h.engine,
            })
        })
        .collect()
}

fn go_recent() -> Vec<edge_status::RecentHit> {
    let Some(v) = read_json_file("/tmp/netsanitizer-18080.status") else {
        return Vec::new();
    };
    let Some(list) = v.get("recent").and_then(serde_json::Value::as_array) else {
        return Vec::new();
    };
    list.iter()
        .take(30)
        .map(|h| edge_status::RecentHit {
            time: h.get("time").and_then(serde_json::Value::as_str).unwrap_or("").to_string(),
            host: h.get("host").and_then(serde_json::Value::as_str).unwrap_or("").to_string(),
            url: h.get("url").and_then(serde_json::Value::as_str).unwrap_or("").to_string(),
            rule: h.get("rule").and_then(serde_json::Value::as_str).unwrap_or("").to_string(),
            client: h.get("client").and_then(serde_json::Value::as_str).unwrap_or("").to_string(),
            kind: h.get("kind").and_then(serde_json::Value::as_str).unwrap_or("rule").to_string(),
            engine: h.get("engine").and_then(serde_json::Value::as_str).unwrap_or("go").to_string(),
        })
        .collect()
}

fn go_traces() -> Vec<edge_status::Trace> {
    let Some(v) = read_json_file("/tmp/netsanitizer-18080.status") else {
        return Vec::new();
    };
    let Some(list) = v.get("traces").and_then(serde_json::Value::as_array) else {
        return Vec::new();
    };
    list.iter()
        .take(30)
        .map(|t| edge_status::Trace {
            time: t.get("time").and_then(serde_json::Value::as_str).unwrap_or("").to_string(),
            client: t.get("client").and_then(serde_json::Value::as_str).unwrap_or("").to_string(),
            proto: t.get("proto").and_then(serde_json::Value::as_str).unwrap_or("").to_string(),
            host: t.get("host").and_then(serde_json::Value::as_str).unwrap_or("").to_string(),
            url: t.get("url").and_then(serde_json::Value::as_str).unwrap_or("").to_string(),
            action: t.get("action").and_then(serde_json::Value::as_str).unwrap_or("").to_string(),
            rule: t.get("rule").and_then(serde_json::Value::as_str).unwrap_or("").to_string(),
            total_ms: t.get("total_ms").and_then(serde_json::Value::as_f64).unwrap_or(0.0),
            match_ms: t.get("match_ms").and_then(serde_json::Value::as_f64).unwrap_or(0.0),
            connect_ms: t.get("connect_ms").and_then(serde_json::Value::as_f64).unwrap_or(0.0),
            tls_ms: t.get("tls_ms").and_then(serde_json::Value::as_f64).unwrap_or(0.0),
            ttfb_ms: t.get("ttfb_ms").and_then(serde_json::Value::as_f64).unwrap_or(0.0),
            body_ms: t.get("body_ms").and_then(serde_json::Value::as_f64).unwrap_or(0.0),
            rewrite_ms: t.get("rewrite_ms").and_then(serde_json::Value::as_f64).unwrap_or(0.0),
            cache_hit: t.get("cache_hit").and_then(serde_json::Value::as_bool).unwrap_or(false),
        })
        .collect()
}

/// 把 Go 编排面独有的顶层字段并入 Rust 状态文档。
///
/// 只补 Rust 状态里没有的键：counters / rules / engine_mode 这类"当前边缘自己
/// 说了算"的字段绝不能被 Go 热备的数值覆盖，否则切到 Rust 后数字会串台。
/// `edge` 单独写死成 rust，供 LuCI 判断"谁是边缘"。
fn merge_guard_status(doc: &mut serde_json::Value) {
    let Some(dst) = doc.as_object_mut() else {
        return;
    };
    // Rust 本地握手级兜底（counters 展平出来的 `sni_block_local`）。
    let local = dst
        .get("sni_block_local")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let Some(guard) = read_json_file("/tmp/netsanitizer-guard/status.json") else {
        // guard 未部署：SNI 前置只剩 Rust 本地兜底。
        dst.insert("sni_block".to_string(), serde_json::json!(local));
        dst.insert("sni_blocked".to_string(), serde_json::json!(0u64));
        return;
    };
    let num = |k: &str| guard.get(k).and_then(|v| v.as_u64()).unwrap_or(0);
    let guard_raw = num("enforced_applied");
    // guard 是独立常驻进程，`enforced_applied` 是它自己从启动起的累计（可达数小时），
    // 而本文件里的其它计数是本次启动累计。直接相加会让"综合拦截率"用一个更长窗口的
    // 分子配一个更短窗口的分母（现场表现：已过滤广告显示 0 但 SNI 已有 1360+）。
    // 这里在这个进程内记住基线，只报"本次启动以来 guard 又阻断多少"。
    let guard_blocked = {
        let mut base = GUARD_BASE.lock().unwrap_or_else(|e| e.into_inner());
        match *base {
            None => {
                *base = Some(guard_raw);
                0
            }
            Some(b) if guard_raw >= b => guard_raw - b,
            // guard 重启（计数回到 0）或换了个更小的值：重设基线，不报负数。
            Some(_) => {
                *base = Some(guard_raw);
                0
            }
        }
    };
    // 概览 KPI 读顶层 `sni_block`（= guard nft 层 + Rust 本地兜底合计，同一时间窗）；
    // `sni_blocked` 保留 guard 的窗口内值，`sni_block_guard_total` 是 guard 自身累计，
    // `sni_block_local` 保留 Rust 本地数。
    dst.insert(
        "sni_block_guard_total".to_string(),
        serde_json::json!(guard_raw),
    );
    dst.insert(
        "sni_block".to_string(),
        serde_json::json!(local + guard_blocked),
    );
    dst.insert("sni_blocked".to_string(), serde_json::json!(guard_blocked));
    dst.insert("sni_found".to_string(), serde_json::json!(num("sni_found")));
    dst.insert(
        "client_hellos".to_string(),
        serde_json::json!(num("client_hellos")),
    );
    if let Some(mode) = guard.get("mode").and_then(|v| v.as_str()) {
        dst.insert("guard_mode".to_string(), serde_json::json!(mode));
    }
    dst.insert(
        "guard_enforce".to_string(),
        serde_json::json!(guard
            .get("enforce_active")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)),
    );
}

/// 把 Go 侧的计数并入 Rust 的净化计数。两处都要加：概览读 counters，
/// 同时 `totals` 在 Status 里是 `#[serde(flatten)]`，直接铺在顶层，只改
/// counters 会出现“同一页面两个数”的问题。
fn add_counter(dst: &mut serde_json::Map<String, serde_json::Value>, key: &str, add: u64) {
    if add == 0 {
        return;
    }
    if let Some(obj) = dst.get_mut("counters").and_then(|v| v.as_object_mut()) {
        let cur = obj.get(key).and_then(|v| v.as_u64()).unwrap_or(0);
        obj.insert(key.to_string(), serde_json::json!(cur.saturating_add(add)));
    }
    let cur = dst.get(key).and_then(|v| v.as_u64()).unwrap_or(0);
    dst.insert(key.to_string(), serde_json::json!(cur.saturating_add(add)));
    // 单独留一份 Go 侧贡献，排查“净化量忽然变大”时能区分是谁干的。
    if let Some(obj) = dst.get_mut("counters").and_then(|v| v.as_object_mut()) {
        obj.insert(format!("{key}_go"), serde_json::json!(add));
    }
}

fn merge_go_orchestration(doc: &mut serde_json::Value, include_go_css: bool) {    const RESERVED: &[&str] = &[
        "edge",
        "engine",
        "engine_mode",
        "rust_primary",
        "counters",
        // 净化量走合并（Rust 直连 + Go 委派），不让 Go 的单边数字盖到顶层。
        "css_pages",
        "css_injected",
    ];
    // 这些区块"有内容就以 Go 为准"：Rust 侧对应字段为空壳时会被空数组挡住，
    // 直接覆盖才能让页面上的净化/语义/反拦截明细有数据。
    // page_guard 已由 Rust 自己实现（见 pageguard.rs），不再吃 Go 的空壳数据。
    const OVERLAY: &[&str] = &[
        "semantic_recent",
        "engine_health",
        "html_rust_attempt",
        "semantic_pages",
    ];
    if let Some(go) = read_json_file("/tmp/netsanitizer-18080.status") {
        // 净化有两条路：Rust 解密后自己注入 CSS，以及整条连接 fd 委派给 Go 后
        // 由 netsanitizerd 注入。两边各记各的计数器，概览只读 counters 会漏掉后者
        // （实测 Rust 3 页 / Go 38 页、Rust 387 条 / Go 1570 条）。
        // Go 的计数是进程级全局，多实例时只让 0 号实例并入，避免重复累加。
        let go_pages = go.get("css_pages").and_then(|v| v.as_u64()).unwrap_or(0);
        let go_injected = go.get("css_injected").and_then(|v| v.as_u64()).unwrap_or(0);
        if let (Some(src), Some(dst)) = (go.as_object(), doc.as_object_mut()) {
            for (k, v) in src {
                if RESERVED.contains(&k.as_str()) {
                    continue;
                }
                if OVERLAY.contains(&k.as_str()) {
                    // Go 侧的空壳值（`[]` / `0` / `""`）不能覆盖 Rust 的真实值：
                    // 它的 `semantic_recent` 恒为 `[]`，会把 Rust 刚记下的删除动作清空；
                    // `semantic_pages` 在 Rust 自己记账后也不该被 Go 的 0 盖掉。
                    let empty = match v {
                        serde_json::Value::Null => true,
                        serde_json::Value::Array(a) => a.is_empty(),
                        serde_json::Value::Number(n) => n.as_u64().unwrap_or(0) == 0,
                        serde_json::Value::String(s) => s.is_empty(),
                        _ => false,
                    };
                    if !empty {
                        dst.insert(k.clone(), v.clone());
                    }
                    continue;
                }
                if dst.contains_key(k) {
                    continue;
                }
                dst.insert(k.clone(), v.clone());
            }
            if include_go_css {
                add_counter(dst, "css_pages", go_pages);
                add_counter(dst, "css_injected", go_injected);
            }
        }
    }
    if let Some(dst) = doc.as_object_mut() {
        dst.insert("edge".to_string(), serde_json::json!("rust"));
        // 侧车"零命中"健康告警：跑了 N 次但一次都没命中，说明规则/解码链路
        // 对当前流量是空转（典型：YARA 扫 161 次 0 命中、HTML 净化 134 次 0 移除）。
        // 不判断对错，只把数字摆出来，避免"看起来在跑其实没起作用"。
        let num = |k: &str| dst.get(k).and_then(|v| v.as_u64()).unwrap_or(0);
        let mut warns: Vec<String> = Vec::new();
        let (ys, yh) = (num("yara_scans"), num("yara_hits"));
        if ys >= 50 && yh == 0 {
            warns.push(format!("YARA {ys} 次扫描 0 命中"));
        }
        let (ha, hr) = (num("html_rust_attempt"), num("html_rust_removed"));
        if ha >= 50 && hr == 0 {
            warns.push(format!("HTML 净化 {ha} 次处理 0 移除"));
        }
        let (dfi, dfib) = (num("dfi_sessions"), num("dfi_block_hits"));
        if dfi >= 100 && dfib == 0 {
            warns.push(format!("DFI {dfi} 会话 0 阻断"));
        }
        dst.insert("sidecar_idle_warn".to_string(), serde_json::json!(warns));
    }
}

/// 把 Rust 自己的 DNS 安全观察与 EDNS MAC 指标写进状态文档。
///
/// 为什么必须覆盖：`merge_go_orchestration` 会把 Go 的 `security` 区块整体搬过来，
/// 而 Rust 主 DNS 之后 Go 的 `security.dns` 不再增长（它只统计自己经手的查询），
/// 概览的「DNS 安全」卡片就会停在切换那一刻的旧数。`window`（近 N 天累计）里的
/// DNS 字段同理，所以额外标 `dns_scope=lifetime` 供前端区分口径。
fn inject_dns_security(doc: &mut serde_json::Value) {
    let Some(obj) = doc.as_object_mut() else {
        return;
    };
    if let Some(sec) = DNS_SECURITY.get() {
        let dns = sec.status_json();
        match obj.get_mut("security") {
            Some(serde_json::Value::Object(m)) => {
                m.insert("dns".to_string(), dns);
            }
            _ => {
                obj.insert("security".to_string(), serde_json::json!({ "dns": dns }));
            }
        }
    }
    if let Some(counter) = EDNS_MAC_STRIPPED.get() {
        obj.insert(
            "edns_mac_stripped".to_string(),
            serde_json::json!(counter.load(Ordering::Relaxed)),
        );
    }
    obj.insert("dns_scope".to_string(), serde_json::json!("lifetime"));
    // `window` 是 Go 侧的近 N 天累计，Rust 主边缘下 DNS/请求量都不再进那个库。
    // 把其中的 DNS 字段替换成本次启动的值，避免"综合拦截率"取到陈旧分子。
    const DNS_KEYS: [&str; 7] = [
        "dns_block",
        "dns_only_block",
        "dns_security_block",
        "dns_queries",
        "dns_cache_hits",
        "dns_cache_misses",
        "doh_blocked",
    ];
    let snapshot: Vec<(&str, serde_json::Value)> = DNS_KEYS
        .iter()
        .filter_map(|k| obj.get(*k).map(|v| (*k, v.clone())))
        .collect();
    if let Some(serde_json::Value::Object(w)) = obj.get_mut("window") {
        for (k, v) in snapshot {
            w.insert(k.to_string(), v);
        }
    }
}

fn go_top(key: &str) -> Vec<edge_status::TopEntry> {
    let Some(v) = read_json_file("/tmp/netsanitizer-18080.status") else {
        return Vec::new();
    };
    let Some(list) = v.get(key).and_then(serde_json::Value::as_array) else {
        return Vec::new();
    };
    list.iter()
        .take(8)
        .filter_map(|row| {
            let name = row
                .get("name")
                .or_else(|| row.get("host"))
                .or_else(|| row.get("rule"))
                .and_then(serde_json::Value::as_str)?
                .to_string();
            let count = row
                .get("count")
                .or_else(|| row.get("hits"))
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            Some(edge_status::TopEntry { name, count })
        })
        .collect()
}

/// 多实例的分阶段延迟合并。p95/p99 这类分位数既不能相加，也不能在各实例之间
/// 取平均（会吃掉长尾、把抖动抹平）：必须把各实例落盘的最近样本汇到一起重算。
/// 缺明细（老二进制、实例刚重启还没落盘）时保留实例 0 的值，并打 `partial`。
fn merge_latency(obj: &mut serde_json::Value, status_path: &str, instances: i64) {
    const SERIES: &[&str] = &["total", "match", "connect", "tls", "upstream", "body", "rewrite"];
    let mut details: Vec<serde_json::Value> = Vec::new();
    for i in 0..instances.max(1) {
        let p = format!("{status_path}.{i}.lat");
        let fresh = std::fs::metadata(&p)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.elapsed().ok())
            .map(|d| d.as_secs() <= 12)
            .unwrap_or(false);
        if !fresh {
            continue;
        }
        if let Some(v) = read_json_file(&p) {
            details.push(v);
        }
    }
    if details.is_empty() {
        return;
    }
    let mut merged: Vec<(&'static str, serde_json::Value)> = Vec::new();
    let mut match_stats: Option<(u64, f64, f64)> = None;
    for series in SERIES {
        let (mut count, mut sum, mut max) = (0u64, 0f64, 0f64);
        let mut samples: Vec<f64> = Vec::new();
        for d in &details {
            let Some(s) = d.get(*series) else { continue };
            count += s.get("count").and_then(|v| v.as_u64()).unwrap_or(0);
            sum += s.get("sum").and_then(|v| v.as_f64()).unwrap_or(0.0);
            max = max.max(s.get("max").and_then(|v| v.as_f64()).unwrap_or(0.0));
            if let Some(arr) = s.get("samples").and_then(|v| v.as_array()) {
                for x in arr {
                    if let Some(f) = x.as_f64() {
                        samples.push(f);
                    }
                }
            }
        }
        if count == 0 {
            continue;
        }
        samples.sort_by(|a, b| a.total_cmp(b));
        let avg = sum / count as f64;
        let p95 = round3(quantile(&samples, 0.95));
        if *series == "match" {
            match_stats = Some((count, p95, round3(avg)));
        }
        merged.push((
            series,
            serde_json::json!({
                "count": count,
                "p50_ms": round3(quantile(&samples, 0.50)),
                "p95_ms": p95,
                "p99_ms": round3(quantile(&samples, 0.99)),
                "avg_ms": round3(avg),
                // max 用各实例上报的精确 max：样本窗口只有最近 256 条，
                // 真正的峰值可能已经滚出窗口。
                "max_ms": round3(max),
            }),
        ));
    }
    if merged.is_empty() {
        return;
    }
    if let Some(lat) = obj.get_mut("latency").and_then(|v| v.as_object_mut()) {
        for (k, v) in merged {
            lat.insert(k.to_string(), v);
        }
        lat.insert(
            "merged_instances".to_string(),
            serde_json::json!(details.len()),
        );
        lat.insert(
            "partial".to_string(),
            // 以配置的实例数为基准：兄弟掉线时 aggregated_instances 会变小，
            // 但"这次 p95 没覆盖全部实例"这件事必须显式标出来。
            serde_json::json!((details.len() as i64) < instances),
        );
    }
    // SLO 面板的 Rust 行直接读 rust_engine.match_*，必须跟着合并后的 match 行走，
    // 否则页面显示的还是实例 0 的 p95。
    if let (Some((ops, p95, avg)), Some(re)) = (
        match_stats,
        obj.get_mut("rust_engine")
            .and_then(|v| v.as_object_mut()),
    ) {
        re.insert("match_ops".to_string(), serde_json::json!(ops));
        re.insert(
            "match_p95_ns".to_string(),
            serde_json::json!((p95 * 1_000_000.0) as u64),
        );
        re.insert(
            "match_avg_ns".to_string(),
            serde_json::json!((avg * 1_000_000.0) as u64),
        );
    }
}

/// 多进程实例状态聚合：把兄弟实例的**累计型**字段相加，派生值在本函数内重算。
///
/// 只认 mtime 在 12 秒内的兄弟文件（状态每 2 秒刷新）：进程被杀后残留的旧文件
/// 如果继续累加，概览上的计数只会涨不会跌，比"少算一个实例"更糟。
/// 不可加的字段（规则数、配置量）保留实例 0 的值；`latency` 由 `merge_latency`
/// 用各实例落盘的原始样本重算全局分位数。
fn aggregate_instance_status(
    mut doc: serde_json::Value,
    status_path: &str,
    own_index: i64,
    instances: i64,
) -> serde_json::Value {
    const CUMULATIVE_TOP: &[&str] = &[
        "socket_shards",
        "h3_socket_shards",
        "dns_cache_entries",
        "dns_cache_coalesced",
        "h3_conns",
        "h3_requests",
        "h3_admitted",
        "h3_request_started",
        "h3_request_done",
        "h3_errors",
        "h3_upstream_fail",
        "h3_fallback_failed",
        "h3_fallbacks",
        "h3_passthrough",
        "h3_pinned_abort",
        "h3_no_request",
        "h3_handshake_failed",
        "cache_hits",
        "cache_misses",
        // 每实例独立的匹配缓存，条目数相加才是真实占用；
        // 只取实例 0 会让命中率看起来远高于缓存规模应有的水平。
        "cache_size",
        "anti_hits",
        "anti_loaders",
        "anti_globals",
        "anti_surrogates",
        "anti_blank_iframes",
        "behavior_samples",
        "page_breaks",
        "client_aborts",
    ];
    let mut sibs: Vec<serde_json::Value> = Vec::new();
    for i in 0..instances.max(1) {
        if i == own_index {
            continue;
        }
        let p = format!("{status_path}.{i}");
        let fresh = std::fs::metadata(&p)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.elapsed().ok())
            .map(|d| d.as_secs() <= 12)
            .unwrap_or(false);
        if !fresh {
            continue;
        }
        if let Some(v) = read_json_file(&p) {
            sibs.push(v);
        }
    }
    let live = sibs.len() as i64 + 1;
    {
        let Some(obj) = doc.as_object_mut() else {
            return doc;
        };
        obj.insert("instance".to_string(), serde_json::json!(0));
        obj.insert("instances".to_string(), serde_json::json!(instances));
        obj.insert("aggregated_instances".to_string(), serde_json::json!(live));
    }
    // 延迟合并独立于"有没有活着的兄弟"：兄弟全掉线时也要落 merged_instances=1、
    // partial=true，否则页面上的 p95 会悄悄退回实例 0 的数字而没有任何提示。
    merge_latency(&mut doc, status_path, instances);
    let Some(obj) = doc.as_object_mut() else {
        return doc;
    };
    if sibs.is_empty() {
        return doc;
    }
    // 计数器同时以两种形态出现：`counters` 子对象，以及 `#[serde(flatten)]`
    // 展开到顶层的同名标量（LuCI 概览读的是顶层 `total_urls`/`block`）。
    // 之前只加 `counters`，导致骨架里总数是 155、页面顶部还是 141。
    // `totals` 在 JSON 里根本不存在（flatten 不会产生这个键），一并兼容旧文档。
    const COUNTER_KEYS: &[&str] = &[
        "decrypt",
        "passthrough",
        "block",
        "errors",
        "tls_failures",
        "go_delegate",
        "go_delegate_fail",
        "total_urls",
        "blocked_urls",
        "dns_block",
        "dns_only_block",
        "dns_queries",
        "dns_stripped",
        "dns_alt_svc",
        "doh_blocked",
        "css_pages",
        "css_injected",
        "rewrites",
        "hls_manifests",
        "hls_live_skipped",
        "hls_segments_removed",
        "body_oversize",
        "dns_cache_hits",
        "dns_cache_misses",
        "dfi_block_hits",
        "upstream_proxy_ok",
        "proxy_tls_fallback",
        "learn_add",
        "learn_skip",
        "sni_block_local",
        "dns_security_block",
        "plain_http",
    ];
    // 平均命中耗时按命中次数加权：直接取实例 0 会把另一个实例的缓存表现吞掉。
    // 必须在 `cache_hits` 被合并之前算，否则拿不到各实例自己的权重。
    {
        let mut wsum = 0f64;
        let mut wcount = 0u64;
        let mut acc = |hits: u64, avg_us: u64| {
            wsum += hits as f64 * avg_us as f64;
            wcount += hits;
        };
        acc(
            obj.get("cache_hits").and_then(|v| v.as_u64()).unwrap_or(0),
            obj.get("cache_hit_avg_us").and_then(|v| v.as_u64()).unwrap_or(0),
        );
        for s in &sibs {
            acc(
                s.get("cache_hits").and_then(|v| v.as_u64()).unwrap_or(0),
                s.get("cache_hit_avg_us").and_then(|v| v.as_u64()).unwrap_or(0),
            );
        }
        if wcount > 0 {
            obj.insert(
                "cache_hit_avg_us".to_string(),
                serde_json::json!((wsum / wcount as f64).round() as u64),
            );
        }
    }
    for key in ["counters", "totals"] {
        if let Some(serde_json::Value::Object(dst)) = obj.get_mut(key) {
            for name in COUNTER_KEYS {
                let mut sum = dst.get(*name).and_then(|v| v.as_u64()).unwrap_or(0);
                for s in &sibs {
                    sum += s
                        .get(key)
                        .and_then(|c| c.get(*name))
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0);
                }
                dst.insert((*name).to_string(), serde_json::json!(sum));
            }
        }
    }
    for name in COUNTER_KEYS {
        if !obj.contains_key(*name) {
            continue;
        }
        let mut sum = obj.get(*name).and_then(|v| v.as_u64()).unwrap_or(0);
        for s in &sibs {
            sum += s.get(*name).and_then(|v| v.as_u64()).unwrap_or(0);
        }
        obj.insert((*name).to_string(), serde_json::json!(sum));
    }
    // 多实例聚合时，`sni_block`（= guard 全局 + 各实例本地兜底）不能靠 COUNTER_KEYS
    // 直接相加（否则 guard 的全局数会被重复加 N 次）。这里用已相加的 sni_block_local
    // 重算合计：合计 = 本地合计 + guard 全局。
    {
        let local = obj
            .get("sni_block_local")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let guard = obj.get("sni_blocked").and_then(|v| v.as_u64()).unwrap_or(0);
        obj.insert("sni_block".to_string(), serde_json::json!(local + guard));
    }
    for key in CUMULATIVE_TOP {
        let mut sum = obj.get(*key).and_then(|v| v.as_u64()).unwrap_or(0);
        for s in &sibs {
            sum += s.get(*key).and_then(|v| v.as_u64()).unwrap_or(0);
        }
        obj.insert((*key).to_string(), serde_json::json!(sum));
    }
    // 命中排行：各实例各自维护自己的 host/rule 计数，直接取实例 0 会漏掉
    // 被内核分到别的实例的流量。按名字相加后再排序。
    for key in ["top_hosts", "top_rules"] {
        let rows = {
            let mut merged: std::collections::HashMap<String, u64> = Default::default();
            let mut eat = |v: Option<&serde_json::Value>| {
                let Some(list) = v.and_then(|v| v.as_array()) else {
                    return;
                };
                for row in list {
                    let Some(name) = row.get("name").and_then(|v| v.as_str()) else {
                        continue;
                    };
                    *merged.entry(name.to_string()).or_insert(0) +=
                        row.get("count").and_then(|v| v.as_u64()).unwrap_or(0);
                }
            };
            eat(obj.get(key));
            for s in &sibs {
                eat(s.get(key));
            }
            let mut rows: Vec<(String, u64)> = merged.into_iter().collect();
            rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            rows.truncate(8);
            rows
        };
        let out: Vec<serde_json::Value> = rows
            .into_iter()
            .map(|(name, count)| serde_json::json!({ "name": name, "count": count }))
            .collect();
        obj.insert(key.to_string(), serde_json::Value::Array(out));
    }
    // `h3_last_*` 是"最近一次"快照而不是计数：取第一个非空值，别让实例 0
    // 的空字符串把另一个实例的真实原因盖掉。
    for key in ["h3_last_sni", "h3_last_reason"] {
        if obj.get(key).and_then(|v| v.as_str()).unwrap_or("").is_empty() {
            let found = sibs
                .iter()
                .filter_map(|s| s.get(key).and_then(|v| v.as_str()))
                .find(|v| !v.is_empty())
                .map(|v| v.to_string());
            if let Some(v) = found {
                obj.insert(key.to_string(), serde_json::json!(v));
            }
        }
    }
    // page_guard（页面端反拦截）也是纯累计计数：多实例时必须相加，否则概览
    // 只反映实例 0 的命中，看起来"多开进程反而拦得少了"。
    const PG_CUM: &[&str] = &[
        "events",
        "anti_hits",
        "anti_loaders",
        "anti_globals",
        "surrogates",
        "blank_iframes",
        "behavior_samples",
        "dom_bursts",
        "occlusions",
        "click_ads",
        "dwell_ads",
        "page_breaks",
        "promotions",
    ];
    if let Some(serde_json::Value::Object(dst)) = obj.get_mut("page_guard") {
        for key in PG_CUM {
            let mut sum = dst.get(*key).and_then(|v| v.as_u64()).unwrap_or(0);
            for s in &sibs {
                sum += s
                    .get("page_guard")
                    .and_then(|p| p.get(*key))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
            }
            dst.insert((*key).to_string(), serde_json::json!(sum));
        }
        // 站点数取各实例最大值：同一站点可能同时被两个实例记过风险，
        // 相加会把"风险站点数"算成两倍。
        for key in ["risk_hosts", "enforced_hosts"] {
            let mut best = dst.get(key).and_then(|v| v.as_i64()).unwrap_or(0);
            for s in &sibs {
                best = best.max(
                    s.get("page_guard")
                        .and_then(|p| p.get(key))
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0),
                );
            }
            dst.insert(key.to_string(), serde_json::json!(best));
        }
        // 风险站点：按 host 合并取最高分，再按分数倒序取前 16。
        let mut risk_map: std::collections::BTreeMap<String, serde_json::Value> = Default::default();
        let mut take_risk = |arr: Option<&serde_json::Value>| {
            if let Some(list) = arr.and_then(|v| v.as_array()) {
                for item in list {
                    let Some(host) = item.get("host").and_then(|v| v.as_str()) else { continue };
                    let score = item.get("score").and_then(|v| v.as_i64()).unwrap_or(0);
                    let better = risk_map
                        .get(host)
                        .and_then(|v| v.get("score"))
                        .and_then(|v| v.as_i64())
                        .map(|s| score > s)
                        .unwrap_or(true);
                    if better {
                        risk_map.insert(host.to_string(), item.clone());
                    }
                }
            }
        };
        take_risk(dst.get("risk"));
        for s in &sibs {
            take_risk(s.get("page_guard").and_then(|p| p.get("risk")));
        }
        let mut risk: Vec<serde_json::Value> = risk_map.into_values().collect();
        risk.sort_by(|a, b| {
            let sa = a.get("score").and_then(|v| v.as_i64()).unwrap_or(0);
            let sb = b.get("score").and_then(|v| v.as_i64()).unwrap_or(0);
            sb.cmp(&sa)
        });
        risk.truncate(16);
        dst.insert("risk".to_string(), serde_json::Value::Array(risk));
        // 最近事件：按 (type|kind|host|url) 去重后保留 12 条。
        let mut seen: std::collections::HashSet<String> = Default::default();
        let mut recent: Vec<serde_json::Value> = Vec::new();
        let mut take_recent = |arr: Option<&serde_json::Value>, seen: &mut std::collections::HashSet<String>| {
            if let Some(list) = arr.and_then(|v| v.as_array()) {
                for item in list {
                    let key = format!(
                        "{}|{}|{}|{}",
                        item.get("type").and_then(|v| v.as_str()).unwrap_or(""),
                        item.get("kind").and_then(|v| v.as_str()).unwrap_or(""),
                        item.get("host").and_then(|v| v.as_str()).unwrap_or(""),
                        item.get("url").and_then(|v| v.as_str()).unwrap_or("")
                    );
                    if seen.insert(key) {
                        recent.push(item.clone());
                    }
                }
            }
        };
        take_recent(dst.get("recent"), &mut seen);
        for s in &sibs {
            take_recent(s.get("page_guard").and_then(|p| p.get("recent")), &mut seen);
        }
        recent.truncate(12);
        dst.insert("recent".to_string(), serde_json::Value::Array(recent));
    }
    // rust_engine 里 hits/blocks/errors 与潜在特征（latent）的 pages/candidates
    // 是累计值；rules/net_rules 等配置量每个进程都一样，相加会把规则数翻倍。
    // `latent_recent` 是最近样本列表，按键去重合并后截断。
    if let Some(serde_json::Value::Object(dst)) = obj.get_mut("rust_engine") {
        for key in ["hits", "blocks", "errors", "latent_pages", "latent_candidates"] {
            let mut sum = dst.get(key).and_then(|v| v.as_u64()).unwrap_or(0);
            for s in &sibs {
                sum += s
                    .get("rust_engine")
                    .and_then(|e| e.get(key))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
            }
            dst.insert(key.to_string(), serde_json::json!(sum));
        }
        let mut seen: std::collections::HashSet<String> = Default::default();
        let mut merged: Vec<serde_json::Value> = Vec::new();
        let mut take = |arr: Option<&serde_json::Value>, seen: &mut std::collections::HashSet<String>| {
            let Some(list) = arr.and_then(|v| v.as_array()) else {
                return;
            };
            for item in list {
                if seen.insert(item.to_string()) {
                    merged.push(item.clone());
                }
            }
        };
        take(dst.get("latent_recent"), &mut seen);
        for s in &sibs {
            take(
                s.get("rust_engine").and_then(|e| e.get("latent_recent")),
                &mut seen,
            );
        }
        merged.truncate(12);
        dst.insert("latent_recent".to_string(), serde_json::Value::Array(merged));
    }
    // 最近命中 / 轨迹：合并后按时间倒序取前 40 条（time 是 HH:MM:SS，字典序即时间序）。
    for key in ["recent", "traces"] {
        let mut merged: Vec<serde_json::Value> = obj
            .get(key)
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        for s in &sibs {
            if let Some(arr) = s.get(key).and_then(|v| v.as_array()) {
                merged.extend(arr.iter().cloned());
            }
        }
        merged.sort_by(|a, b| {
            let ta = a.get("time").and_then(|v| v.as_str()).unwrap_or("");
            let tb = b.get("time").and_then(|v| v.as_str()).unwrap_or("");
            tb.cmp(ta)
        });
        merged.truncate(40);
        obj.insert(key.to_string(), serde_json::Value::Array(merged));
    }
    // DNS 缓存命中率必须按合并后的 hits/misses 重算：直接取实例 0 的百分比会假低。
    let hits = obj
        .get("counters")
        .and_then(|c| c.get("dns_cache_hits"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let misses = obj
        .get("counters")
        .and_then(|c| c.get("dns_cache_misses"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let rate = if hits + misses > 0 {
        hits as f64 * 100.0 / (hits + misses) as f64
    } else {
        0.0
    };
    obj.insert("dns_cache_hit_rate".to_string(), serde_json::json!(rate));
    doc
}

fn spawn_status(
    path: String,
    listen: String,
    dns_listen: String,
    ca_dir: String,
    dns_mode: String,
    instance: i64,
    instances: i64,
    shards: usize,
    h3_shards: usize,
    aggregate: Option<String>,
    state: Arc<State>,
) {
    let started = edge_status::now_epoch();
    tokio::spawn(async move {
        let ca_cert = Path::new(&ca_dir).join("ca.crt");
        let fingerprint = edge_status::sha256_file(&ca_cert);
        loop {
            let snap = state.counters.snapshot();
            let semantic = state.engine_socket.is_some();
            let (cache_hits, cache_misses, _, cache_size) = state.rules.match_stats();
            let (mut recent, mut traces, mut top_hosts, mut top_rules, latency, lat_detail) = match state.runtime.lock() {
                Ok(rt) => {
                    let latency = serde_json::json!({
                        "total": rt.total_ms.view(),
                        "match": rt.match_ms.view(),
                        "connect": rt.connect_ms.view(),
                        "tls": rt.tls_ms.view(),
                        "upstream": rt.ttfb_ms.view(),
                        "body": rt.body_ms.view(),
                        "rewrite": rt.rewrite_ms.view(),
                    });
                    // 只有多实例才需要明细（单实例 p95 用 view() 就够了，不必多写文件）。
                    let detail = if instances > 1 { rt.latency_detail() } else { serde_json::json!({}) };
                    (
                        rt.recent.iter().cloned().collect::<Vec<_>>(),
                        rt.traces.iter().cloned().collect::<Vec<_>>(),
                        rt.top_hosts(),
                        rt.top_rules(),
                        latency,
                        detail,
                    )
                }
                Err(_) => (Vec::new(), Vec::new(), Vec::new(), Vec::new(), serde_json::json!({}), serde_json::json!({})),
            };
            // 概览/诊断页的“最近拦截”必须反映全链路真实拦截：边缘自身命中只是一部分，
            // 大量判定由 engine socket / guard / DFI 完成并写入 block-events.jsonl。
            // 事件流有内容就以它为准（更新时间更及时、字段更全），
            // 否则回退边缘自身缓冲，再退 Go 热备的历史样本。
            let ev = recent_hits(18);
            if !ev.is_empty() {
                recent = ev;
            } else if recent.is_empty() {
                recent = go_recent();
            }
            if traces.is_empty() {
                traces = go_traces();
            }
            if top_hosts.is_empty() {
                top_hosts = go_top("top_hosts");
            }
            if top_rules.is_empty() {
                top_rules = go_top("top_rules");
            }
            let (dfi_enabled, mut dfi_mode, dfi, go_dfi_hits, go_dfi_entries, go_dfi_ready) = load_dfi();
            let (rust_dfi_entries, rust_dfi_ready, rust_dfi_mode) = state.dfi_blocks.stats();
            if dfi_mode.is_empty() {
                dfi_mode = rust_dfi_mode;
            }
            let dfi_block_hits = snap.dfi_block_hits.max(go_dfi_hits);
            let dfi_block_entries = rust_dfi_entries.max(go_dfi_entries as usize) as u64;
            let dfi_block_ready = rust_dfi_ready || go_dfi_ready;
            let dns_cache_entries = snap.dns_cache_entries;
            // 命中率必须用 Rust 自己的计数算：Go 热备的 DNS 不在链路上，
            // 它的 dns_cache_hit_rate 恒为 0，之前会把概览 KPI 显示成 0%。
            let dns_hits = snap.dns_cache_hits;
            let dns_misses = snap.dns_cache_misses;
            let dns_coalesced = snap.dns_cache_coalesced;
            let dns_cache_hit_rate = if dns_hits + dns_misses > 0 {
                (dns_hits as f64) * 100.0 / ((dns_hits + dns_misses) as f64)
            } else {
                0.0
            };
            let mut go_engine = if let Some(socket) = state.go_action_socket.as_deref() {
                go_action_status(socket).await
            } else {
                serde_json::json!({"ready": false, "socket": ""})
            };
            // Go 解密面的实时计数（total_urls/block）不在 action socket 里，只在它的状态文档里。
            // Rust 主边缘下大量连接是 fd 委派给 Go 解密的，内容层阻断都记在 Go 上；
            // 不并进来，概览的「内容层/HTTP 拦截」会永远显示 0。
            if let Some(live) = go_live_counters(&state.go_status_path) {
                if let Some(obj) = go_engine.as_object_mut() {
                    obj.insert("total_urls".to_string(), serde_json::json!(live.0));
                    obj.insert("block".to_string(), serde_json::json!(live.1));
                }
            }
            let status = edge_status::Status {
                version: env!("CARGO_PKG_VERSION").to_string(),
                engine: "rust-edge",
                started_at: started,
                uptime: format!("{}s", edge_status::now_epoch().saturating_sub(started)),
                instance,
                instances,
                socket_shards: shards as u64,
                h3_socket_shards: h3_shards as u64,
                listen: listen.clone(),
                dns_listen: dns_listen.clone(),
                decrypt_mode: "smart".to_string(),
                ech_mode: "dns-strip".to_string(),
                quic_mode: "mitm".to_string(),
                dns_mode: dns_mode.clone(),
                ca_fingerprint: fingerprint.clone(),
                ca_dir: ca_dir.clone(),
                // 与 Go status 字段语义对齐：
                // Go rules=展开后的网络阻断总数，net_rules=原始网络规则，css_rules=CSS 规则。
                rules: state.rules_block,
                net_rules: state.rules_total,
                css_rules: state.rules_css,
                counters: snap.clone(),
                totals: snap,
                engine_mode: "rust",
                rust_primary: true,
                rust_engine: serde_json::json!({
                    "ready": true,
                    "pid": std::process::id(),
                    "rules": state.rules_block,
                    "net_rules": state.rules_total,
                    "css": state.rules_css,
                    "extended": state.rules_extended,
                    "rejected": state.rules_rejected,
                    "rejected_samples": state.rules_rejected_samples,
                    "rss_kb": 0,
                    "hits": state.counters.total_urls.load(Ordering::Relaxed),
                    "blocks": state.counters.block.load(Ordering::Relaxed),
                    "errors": state.counters.errors.load(Ordering::Relaxed),
                    // SLO 面板的 rust 行直接用这三个字段（纳秒），
                    // 与 Go 状态里的 match_p95_ns/match_avg_ns 同口径。
                    "match_ops": latency.get("match").and_then(|v| v.get("count")).and_then(serde_json::Value::as_u64).unwrap_or(0),
                    "match_p95_ns": (latency.get("match").and_then(|v| v.get("p95_ms")).and_then(serde_json::Value::as_f64).unwrap_or(0.0) * 1_000_000.0) as u64,
                    "match_avg_ns": (latency.get("match").and_then(|v| v.get("avg_ms")).and_then(serde_json::Value::as_f64).unwrap_or(0.0) * 1_000_000.0) as u64,
                    // 潜在特征影子模型（与 Go 共用 latent.model.json）：只做观察统计。
                    "latent_enabled": state.latent_on,
                    "latent_mode": state.latent_mode,
                    "latent_threshold": state.latent_threshold,
                    "latent_ready": state.latent.ready(),
                    "latent_model": state.latent.version(),
                    "latent_dim": state.latent.dim(),
                    "latent_pages": state.latent_pages.load(Ordering::Relaxed),
                    "latent_candidates": state.latent_candidates.load(Ordering::Relaxed),
                    "latent_reloads": state.latent.reloads(),
                    "latent_recent": state.latent_recent.lock().unwrap().iter().cloned().collect::<Vec<_>>(),
                }),
                go_engine,
                semantic_enabled: semantic,
                semantic_mode: if semantic { "enforce" } else { "off" },
                semantic_html_mode: state.semhtml.mode.as_str().to_string(),
                hls_filter: state.hls_filter,
                hls_skip_live: state.hls_skip_live,
                dns_cache_entries,
                dns_cache_hit_rate,
                dns_cache_enabled: true,
                dns_cache_coalesced: dns_coalesced,
                dns_only_domains: DNS_ONLY_DOMAINS.load(Ordering::Relaxed),
                dns_only_allow: DNS_ONLY_ALLOW.load(Ordering::Relaxed),
                dfi_enabled,
                dfi_mode,
                dfi,
                dfi_block_hits,
                dfi_block_entries,
                dfi_block_ready,
                recent,
                traces,
                top_hosts,
                top_rules,
                latency,
                cache_hits: cache_hits as u64,
                cache_misses: cache_misses as u64,
                cache_size: cache_size as u64,
                cache_hit_avg_us: state.rules.cache_hit_avg_us(),
                client_aborts: state.client_aborts.load(Ordering::Relaxed),
                learned: state.learned_count.load(Ordering::Relaxed),
                h3_requests: state.h3.requests.load(Ordering::Relaxed),
                h3_conns: state.h3.conns.load(Ordering::Relaxed),
                h3_admitted: state.h3.conns.load(Ordering::Relaxed),
                h3_request_started: state.h3.requests.load(Ordering::Relaxed),
                h3_request_done: state.h3.request_done.load(Ordering::Relaxed),
                h3_errors: state.h3.errors.load(Ordering::Relaxed),
                h3_upstream_fail: state.h3.upstream_fail.load(Ordering::Relaxed),
                h3_fallback_failed: state.h3.fallback_failed.load(Ordering::Relaxed),
                h3_fallbacks: state.h3.fallbacks.load(Ordering::Relaxed),
                h3_passthrough: state.h3.passthrough.load(Ordering::Relaxed),
                h3_pinned_abort: state.h3.pinned_abort.load(Ordering::Relaxed),
                h3_no_request: state.h3.no_request.load(Ordering::Relaxed),
                h3_no_request_top: {
                    let mut v: Vec<(String, u64)> = state
                        .h3
                        .no_req_by_sni
                        .lock()
                        .map(|m| m.iter().map(|(k, n)| (k.clone(), *n)).collect())
                        .unwrap_or_default();
                    v.sort_by(|a, b| b.1.cmp(&a.1));
                    v.into_iter()
                        .take(5)
                        .map(|(k, n)| format!("{k}×{n}"))
                        .collect()
                },
                h3_handshake_failed: state.h3.handshake_failed.load(Ordering::Relaxed),
                h3_upstream_skip: state.h3.upstream_skip.load(Ordering::Relaxed),
                h3_last_sni: state.h3.last_sni.lock().map(|v| v.clone()).unwrap_or_default(),
                h3_last_reason: state.h3.last_reason.lock().map(|v| v.clone()).unwrap_or_default(),
                semantic_recent: semantic_recent_list(8),
            };
            // 概览页需要 Go 编排面独有的区块（engine_health / page_guard / semantic_pages /
            // html_rust_attempt 等）。Rust 边缘自身不产出这些字段，直接把这些区块从
            // Go 状态文件补齐，否则切换后 SLO、净化、页面端反拦截会显示"未启动"。
            let mut doc = serde_json::to_value(&status).unwrap_or(serde_json::json!({}));
            merge_go_orchestration(&mut doc, instance == 0);
            // SNI 前置阻断由独立 guard 进程在 nft 层执行，Rust 边缘没有这部分计数；
            // 概览的「SNI 前置」KPI 与诊断页需要它，否则 Rust 主边缘下恒显示 0。
            merge_guard_status(&mut doc);
            // DNS 安全观察与 EDNS MAC 剥离：Go 的 `security.dns` 在 Rust 主 DNS 下是陈旧值，
            // 这里用 Rust 自己的统计覆盖；`window` 里的 DNS 计数同理（见 sanitize_window_dns）。
            inject_dns_security(&mut doc);
            // page_guard 以 Rust 边缘自己的统计为准（Go 热备那侧的计数只覆盖它自己的进程）。
            if let Some(obj) = doc.as_object_mut() {
                obj.insert(
                    "page_guard".to_string(),
                    serde_json::to_value(state.page.snapshot()).unwrap_or(serde_json::json!({})),
                );
                // 顶层 anti_* 兼容字段：LuCI 某些旧面板直接读顶层。
                let pg = state.page.snapshot();
                obj.insert("anti_hits".to_string(), serde_json::json!(pg.anti_hits));
                obj.insert("anti_loaders".to_string(), serde_json::json!(pg.anti_loaders));
                obj.insert("anti_globals".to_string(), serde_json::json!(pg.anti_globals));
                obj.insert("anti_surrogates".to_string(), serde_json::json!(pg.surrogates));
                obj.insert("anti_blank_iframes".to_string(), serde_json::json!(pg.blank_iframes));
                obj.insert("behavior_samples".to_string(), serde_json::json!(pg.behavior_samples));
                obj.insert("page_breaks".to_string(), serde_json::json!(pg.page_breaks));
                obj.insert("anti_mode".to_string(), serde_json::json!(pg.anti_mode));
            }
            if let Err(e) = edge_status::write_atomic_value(&path, &doc) {
                eprintln!("netsanitizer-edge: status {path}: {e}");
            }
            // 多实例：额外落一份延迟明细（原始样本），供实例 0 合并 p95/p99。
            // 放到独立文件里而不是塞进 status，是为了让 LuCI/rpcd 读到的状态结构
            // 保持原样（多几百个样本会把 JSON 撑大十倍，页面解析也会变慢）。
            if instances > 1 {
                let lat_path = format!("{path}.lat");
                if let Err(e) = edge_status::write_atomic_value(&lat_path, &lat_detail) {
                    eprintln!("netsanitizer-edge: latency detail {lat_path}: {e}");
                }
            }
            // 多进程：实例 0 额外写一份聚合文件（各实例计数相加、派生值重算），
            // rpcd 只读这一份，LuCI 不需要知道分片/实例的存在。
            if let Some(agg_path) = aggregate.as_deref() {
                // 兄弟文件名以聚合路径为基（`/tmp/netsanitizer-28080.status.<n>`），
                // 不能用实例自己的路径（它已带 `.0` 后缀）。
                let merged = aggregate_instance_status(doc.clone(), agg_path, instance, instances);
                if let Err(e) = edge_status::write_atomic_value(agg_path, &merged) {
                    eprintln!("netsanitizer-edge: aggregate status {agg_path}: {e}");
                }
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    });
}

fn arg(args: &[String], name: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == name)
        .map(|w| w[1].clone())
}

fn parse_upstreams(raw: &str) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for item in raw.split(',') {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        let s = item.replace('#', ":");
        let addr = if s.parse::<SocketAddr>().is_ok() {
            s
        } else if s.contains(':') && !s.starts_with('[') {
            format!("[{s}]:53")
        } else {
            format!("{s}:53")
        };
        if let Ok(sa) = addr.parse() {
            out.push(sa);
        }
    }
    out
}


#[cfg(test)]
mod body_limit_tests {
    use super::*;
    use http_body_util::{BodyExt, Full};

    fn full_body(data: Vec<u8>) -> ProxyBody {
        Full::new(Bytes::from(data))
            .map_err(|e| -> BoxError { match e {} })
            .boxed()
    }

    #[tokio::test]
    async fn small_body_is_buffered() {
        let payload = vec![9u8; 512];
        match collect_limited(full_body(payload.clone()), 1024).await {
            LimitedBody::Complete(v) => assert_eq!(v.len(), payload.len()),
            _ => panic!("small body should complete"),
        }
    }

    #[tokio::test]
    async fn oversize_body_is_streamed_back_without_loss() {
        let payload = vec![7u8; 5000];
        match collect_limited(full_body(payload.clone()), 1024).await {
            LimitedBody::TooLarge(mut b) => {
                let mut got = Vec::new();
                while let Some(frame) = b.frame().await {
                    let frame = frame.expect("frame");
                    if let Ok(data) = frame.into_data() {
                        got.extend_from_slice(&data);
                    }
                }
                assert_eq!(got, payload, "prefix + rest must equal original body");
            }
            _ => panic!("oversize body should be passed through"),
        }
    }

    #[test]
    fn only_html_json_is_transformable() {
        let html = Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
            .body(())
            .unwrap();
        let video = Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "video/mp4")
            .body(())
            .unwrap();
        let gzip = Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/html")
            .header(header::CONTENT_ENCODING, "gzip")
            .body(())
            .unwrap();
        let br = Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/html")
            .header(header::CONTENT_ENCODING, "br")
            .body(())
            .unwrap();
        let zstd = Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/html")
            .header(header::CONTENT_ENCODING, "zstd")
            .body(())
            .unwrap();
        assert!(is_transformable(&html));
        assert!(!is_transformable(&video));
        // gzip/br 有解码器，必须缓冲后改写；zstd 没有解码器，只能原样透传。
        assert!(is_transformable(&gzip));
        assert!(is_transformable(&br));
        assert!(!is_transformable(&zstd));
    }

    #[test]
    fn h3_response_drops_hop_by_hop_headers() {
        let mut resp = Response::builder()
            .status(StatusCode::OK)
            .header("transfer-encoding", "chunked")
            .header("connection", "keep-alive")
            .header(header::CONTENT_TYPE, "text/html")
            .body(())
            .unwrap();
        sanitize_h3_response(&mut resp);
        assert!(resp.headers().get("transfer-encoding").is_none());
        assert!(resp.headers().get("connection").is_none());
        assert!(resp.headers().get(header::CONTENT_TYPE).is_some());
    }

    /// GBK 页面（bbs.kafan.cn 那类）注入 CSS/脚本必须逐字节保留原文，
    /// 不能走 UTF-8 lossy 再编码，否则整页中文变 `\u{FFFD}` 而 header 仍是 gbk。
    #[test]
    fn inject_css_keeps_gbk_bytes_intact() {
        let mut html = b"<html><head><meta charset=\"gbk\"></head><body>".to_vec();
        let gbk = [0xd6, 0xd0, 0xce, 0xc4]; // “中文”的 GBK 编码
        html.extend_from_slice(&gbk);
        html.extend_from_slice(b"</body></html>");
        let out = inject_css(&html, ".ads{display:none!important}").expect("inject");
        // 原始每个字节都还在，且没有被替换成 U+FFFD（EF BF BD）
        assert!(find_bytes(&out, &gbk).is_some(), "gbk bytes must survive");
        assert!(find_bytes(&out, &[0xEF, 0xBF, 0xBD]).is_none(), "no U+FFFD");
        assert!(find_bytes(&out, b"id=\"netsanitizer-inject\"").is_some());
        // 重复注入不再叠加
        assert!(inject_css(&out, ".ads{display:none!important}").is_none());
    }

    #[test]
    fn inject_script_keeps_gbk_bytes_intact() {
        let mut html = b"<html><head></head><body>".to_vec();
        let gbk = [0xc4, 0xe3, 0xba, 0xc3]; // “你好”的 GBK 编码
        html.extend_from_slice(&gbk);
        html.extend_from_slice(b"</body></html>");
        let out = inject_script_with_id(&html, "(function(){})();", "netsanitizer-webrtc").expect("inject");
        assert!(find_bytes(&out, &gbk).is_some());
        assert!(find_bytes(&out, &[0xEF, 0xBF, 0xBD]).is_none());
        assert!(find_bytes(&out, b"id=\"netsanitizer-webrtc\"").is_some());
    }

    /// 非 UTF-8 页面上的非 ASCII 片段要降级成 ASCII 转义后照常注入，
    /// 既保住页面编码，也不会像以前那样直接放弃注入（导致助手脚本不出现）。
    #[test]
    fn non_ascii_snippet_escaped_on_non_utf8_page() {
        let gbk = [0xd6, 0xd0, 0xce, 0xc4];
        let mut html = b"<html><head></head><body>".to_vec();
        html.extend_from_slice(&gbk);
        html.extend_from_slice(b"</body></html>");

        let css_out = inject_css(&html, ".x{content:\"\u{4e2d}\"}").expect("css still injected");
        assert!(find_bytes(&css_out, &gbk).is_some(), "gbk bytes must survive");
        let start = find_bytes(&css_out, b"<style id=\"netsanitizer-inject\">").expect("style tag");
        let end = start + find_bytes(&css_out[start..], b"</style>").expect("style close");
        assert!(
            css_out[start..end].iter().all(|b| b.is_ascii()),
            "injected style must be pure ascii"
        );
        assert!(find_bytes(&css_out, b"\\4e2d ").is_some(), "css escaped as \\4e2d ");

        let js_out = inject_script_with_id(&html, "var a=\"\u{4e2d}\";", "netsanitizer-x").expect("js injected");
        assert!(find_bytes(&js_out, &gbk).is_some());
        let start = find_bytes(&js_out, b"<script id=\"netsanitizer-x\">").expect("script tag");
        let end = start + find_bytes(&js_out[start..], b"</script>").expect("script close");
        assert!(js_out[start..end].iter().all(|b| b.is_ascii()));
        assert!(find_bytes(&js_out, b"\\u4e2d").is_some(), "js escaped as \\u4e2d");

        // UTF-8 页面不加转义，原样注入。
        let u8page = b"<html><head></head><body>\xe4\xb8\xad</body></html>";
        let out = inject_css(u8page, ".x{content:\"\u{4e2d}\"}").expect("inject");
        assert!(find_bytes(&out, "\u{4e2d}".as_bytes()).is_some());
        assert!(find_bytes(&out, b"\\4e2d").is_none());
    }

    /// 非 BMP 字符（emoji）转义成代理对，仍是合法 JS。
    #[test]
    fn js_escape_handles_non_bmp() {
        assert_eq!(escape_js_snippet("a\u{1f600}b").as_ref(), "a\\ud83d\\ude00b");
        assert_eq!(escape_css_snippet("\u{4e2d}").as_ref(), "\\4e2d ");
        assert!(matches!(escape_js_snippet("plain"), Cow::Borrowed(_)));
    }
}
