//! 边缘状态文件：字段名与 Go `mitm.Status` 保持兼容，LuCI 可先读新文件。
//!
//! 当前只实现控制面计数；TLS/HTTP/DNS 计数在后续阶段接入同一结构。

use serde::Serialize;
use std::fs;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Default)]
pub struct Counters {
    pub decrypt: AtomicU64,
    pub passthrough: AtomicU64,
    pub block: AtomicU64,
    pub errors: AtomicU64,
    pub tls_failures: AtomicU64,
    pub go_delegate: AtomicU64,
    pub go_delegate_fail: AtomicU64,
    pub total_urls: AtomicU64,
    pub blocked_urls: AtomicU64,
    pub dns_block: AtomicU64,
    /// DNS-only 表（spyware/反追踪，只在 DNS 层生效）命中的拦截次数。
    pub dns_only_block: AtomicU64,
    /// DNS 安全观察（DGA/隧道/rebinding）在 block 模式下的阻断次数。
    pub dns_security_block: AtomicU64,
    /// 明文 HTTP（80 端口）请求数。它走完整过滤管线，不是真直通。
    pub plain_http: AtomicU64,
    pub dns_queries: AtomicU64,
    pub dns_stripped: AtomicU64,
    pub dns_alt_svc: AtomicU64,
    pub doh_blocked: AtomicU64,
    pub css_pages: AtomicU64,
    pub css_injected: AtomicU64,
    pub rewrites: AtomicU64,
    pub hls_manifests: AtomicU64,
    pub hls_live_skipped: AtomicU64,
    pub hls_segments_removed: AtomicU64,
    pub body_oversize: AtomicU64,
    /// 内容编码解压成功的响应数（gzip/deflate）。B 站这类站点对部分路径
    /// 无视 `Accept-Encoding: identity` 恒返回 gzip，必须自己解压才能注入/净化。
    pub content_decoded: AtomicU64,
    /// 内容编码解压失败的响应数（数据损坏 / 超出解压上限），仍原样放行。
    pub content_decode_fail: AtomicU64,
    pub dns_cache_hits: AtomicU64,
    pub dns_cache_misses: AtomicU64,
    pub dns_cache_entries: AtomicU64,
    /// 并发 miss 合并（同一 key 只打一次上游）的命中次数。
    pub dns_cache_coalesced: AtomicU64,
    pub dfi_block_hits: AtomicU64,
    /// 上游代理路径成功次数。
    pub upstream_proxy_ok: AtomicU64,
    /// 代理隧道建好但 TLS 握手失败后改直连的次数（v6-only 站点最常见的坑）。
    pub proxy_tls_fallback: AtomicU64,
    /// 上游连接池命中（复用已有 h2 连接，省掉 TCP+TLS 握手）。
    pub upstream_pool_hit: AtomicU64,
    /// 上游连接池取到但已失效（连接已关闭/GOAWAY），改走新建连接。
    pub upstream_pool_stale: AtomicU64,
    /// 直通链路上的正常中断（客户端取消/对端 RST/管道关闭），不计入 `errors`。
    pub passthrough_abort: AtomicU64,
    /// 证书固定学习：新增直通主机数。
    pub learn_add: AtomicU64,
    /// 证书固定学习：命中广告承载域而跳过的主机数。
    pub learn_skip: AtomicU64,
    /// 握手级 SNI 前置阻断（Rust 边缘本地，guard nft 层之外的兜底）。
    /// 用 `sni_block_local` 命名，避免与状态顶层 `sni_block`（=guard+本地合计）冲突。
    pub sni_block_local: AtomicU64,
    /// 带 SNI 的 ClientHello（TLS 握手尝试）总数，含被 `sni_block_local` 掐断的那些。
    /// 概览的"过滤占比"原来把被阻断的 SNI 数同时当分子和分母（等于给这一层
    /// 记 100%），只要前置阻断一多，最终比例就被抬到 100%。有了分母才能真正
    /// 算 SNI 层的拦截率。
    pub sni_total: AtomicU64,
    /// 80 端口上不是 HTTP 的流量（TLS/私有协议/空连接），已经按字节判出来直接直通。
    pub http_nonhttp: AtomicU64,
    /// 错误分类：上游请求失败（返回 502）。
    pub err_forward: AtomicU64,
    /// 错误分类：直通 splice 失败。
    pub err_passthrough: AtomicU64,
    /// 错误分类：客户端请求行/报文无法被 HTTP 解析器接受。
    pub err_parse: AtomicU64,
    /// 证书固定预判：新学到的 (客户端, 主机) 组合数。
    pub cert_reject_learn: AtomicU64,
    /// 证书固定预判：命中预判表、直接直通（不再做一次注定失败的 MITM）。
    pub cert_reject_skip: AtomicU64,
    /// 语义引擎（`netsanitizer-engine` 的 `SemanticEngine`）调用次数。
    /// 之前只把结果 body 取回来、统计全丢掉，概览「语义过滤」只能读到 Go 的 0，
    /// 看起来像"引擎没生效"。这里把调用/扫描/命中/删除分开记。
    pub semantic_calls: AtomicU64,
    /// 语义处理的页数（JSON 页 + HTML 页，与 Go `semantic_pages` 同口径）。
    pub semantic_pages: AtomicU64,
    /// 其中 JSON 内容层页数（对应 Go `semantic_json`）。
    pub semantic_json: AtomicU64,
    /// 真正进入扫描的候选页数（含未改动页）。
    pub semantic_scanned: AtomicU64,
    /// 引擎判出的广告候选节点数。
    pub semantic_candidates: AtomicU64,
    /// 发生改写的页数（Go 无此字段，便于区分"扫了但没动"）。
    pub semantic_hit: AtomicU64,
    /// 被删除的节点/条数。
    pub semantic_dropped: AtomicU64,
    /// 语义输入字节数。
    pub semantic_bytes_in: AtomicU64,
    /// 语义输出字节数。
    pub semantic_bytes_out: AtomicU64,
    /// 语义最高分（×1000 整型存放，输出时前端 /1000）。
    pub semantic_max_score_milli: AtomicU64,
    /// HTML 语义净化（semhtml）处理页数。
    pub semantic_html_pages: AtomicU64,
    /// HTML 语义净化物理删除块数。
    pub semantic_html_dropped: AtomicU64,
    /// HTML 语义净化 CSS 隐藏块数。
    pub semantic_html_hidden: AtomicU64,
    /// shadow 模式下"本应删除/隐藏"的页数（灰度观察用）。
    pub semantic_html_shadow: AtomicU64,
    /// HTML 语义最高分（×1000）。
    pub semantic_html_max_score_milli: AtomicU64,
}

impl Counters {
    pub fn snapshot(&self) -> CountersSnapshot {
        CountersSnapshot {
            decrypt: self.decrypt.load(Ordering::Relaxed),
            passthrough: self.passthrough.load(Ordering::Relaxed),
            block: self.block.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
            tls_failures: self.tls_failures.load(Ordering::Relaxed),
            go_delegate: self.go_delegate.load(Ordering::Relaxed),
            go_delegate_fail: self.go_delegate_fail.load(Ordering::Relaxed),
            total_urls: self.total_urls.load(Ordering::Relaxed),
            blocked_urls: self.blocked_urls.load(Ordering::Relaxed),
            dns_block: self.dns_block.load(Ordering::Relaxed),
            dns_only_block: self.dns_only_block.load(Ordering::Relaxed),
            dns_security_block: self.dns_security_block.load(Ordering::Relaxed),
            plain_http: self.plain_http.load(Ordering::Relaxed),
            dns_queries: self.dns_queries.load(Ordering::Relaxed),
            dns_stripped: self.dns_stripped.load(Ordering::Relaxed),
            dns_alt_svc: self.dns_alt_svc.load(Ordering::Relaxed),
            doh_blocked: self.doh_blocked.load(Ordering::Relaxed),
            css_pages: self.css_pages.load(Ordering::Relaxed),
            css_injected: self.css_injected.load(Ordering::Relaxed),
            rewrites: self.rewrites.load(Ordering::Relaxed),
            hls_manifests: self.hls_manifests.load(Ordering::Relaxed),
            hls_live_skipped: self.hls_live_skipped.load(Ordering::Relaxed),
            hls_segments_removed: self.hls_segments_removed.load(Ordering::Relaxed),
            body_oversize: self.body_oversize.load(Ordering::Relaxed),
            content_decoded: self.content_decoded.load(Ordering::Relaxed),
            content_decode_fail: self.content_decode_fail.load(Ordering::Relaxed),
            dns_cache_hits: self.dns_cache_hits.load(Ordering::Relaxed),
            dns_cache_misses: self.dns_cache_misses.load(Ordering::Relaxed),
            dns_cache_entries: self.dns_cache_entries.load(Ordering::Relaxed),
            dns_cache_coalesced: self.dns_cache_coalesced.load(Ordering::Relaxed),
            dfi_block_hits: self.dfi_block_hits.load(Ordering::Relaxed),
            upstream_proxy_ok: self.upstream_proxy_ok.load(Ordering::Relaxed),
            proxy_tls_fallback: self.proxy_tls_fallback.load(Ordering::Relaxed),
            upstream_pool_hit: self.upstream_pool_hit.load(Ordering::Relaxed),
            upstream_pool_stale: self.upstream_pool_stale.load(Ordering::Relaxed),
            passthrough_abort: self.passthrough_abort.load(Ordering::Relaxed),
            learn_add: self.learn_add.load(Ordering::Relaxed),
            learn_skip: self.learn_skip.load(Ordering::Relaxed),
            sni_block_local: self.sni_block_local.load(Ordering::Relaxed),
            sni_total: self.sni_total.load(Ordering::Relaxed),
            http_nonhttp: self.http_nonhttp.load(Ordering::Relaxed),
            err_forward: self.err_forward.load(Ordering::Relaxed),
            err_passthrough: self.err_passthrough.load(Ordering::Relaxed),
            err_parse: self.err_parse.load(Ordering::Relaxed),
            cert_reject_learn: self.cert_reject_learn.load(Ordering::Relaxed),
            cert_reject_skip: self.cert_reject_skip.load(Ordering::Relaxed),
            semantic_calls: self.semantic_calls.load(Ordering::Relaxed),
            semantic_pages: self.semantic_pages.load(Ordering::Relaxed),
            semantic_json: self.semantic_json.load(Ordering::Relaxed),
            semantic_scanned: self.semantic_scanned.load(Ordering::Relaxed),
            semantic_candidates: self.semantic_candidates.load(Ordering::Relaxed),
            semantic_hit: self.semantic_hit.load(Ordering::Relaxed),
            semantic_dropped: self.semantic_dropped.load(Ordering::Relaxed),
            semantic_bytes_in: self.semantic_bytes_in.load(Ordering::Relaxed),
            semantic_bytes_out: self.semantic_bytes_out.load(Ordering::Relaxed),
            semantic_max_score_milli: self.semantic_max_score_milli.load(Ordering::Relaxed),
            semantic_html_pages: self.semantic_html_pages.load(Ordering::Relaxed),
            semantic_html_dropped: self.semantic_html_dropped.load(Ordering::Relaxed),
            semantic_html_hidden: self.semantic_html_hidden.load(Ordering::Relaxed),
            semantic_html_shadow: self.semantic_html_shadow.load(Ordering::Relaxed),
            semantic_html_max_score_milli: self
                .semantic_html_max_score_milli
                .load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct CountersSnapshot {
    pub decrypt: u64,
    pub passthrough: u64,
    pub block: u64,
    pub errors: u64,
    pub tls_failures: u64,
    pub go_delegate: u64,
    pub go_delegate_fail: u64,
    pub total_urls: u64,
    pub blocked_urls: u64,
    pub dns_block: u64,
    /// DNS-only 表（spyware/反追踪）拦截次数，与 `dns_block`（规则集域名表）
    /// 分开统计：口径混在一起时无法判断漏过滤到底来自哪张表。
    pub dns_only_block: u64,
    /// DNS 安全观察阻断次数（block 模式）。
    pub dns_security_block: u64,
    /// 明文 HTTP 请求数（走过滤管线，非直通）。
    pub plain_http: u64,
    pub dns_queries: u64,
    pub dns_stripped: u64,
    pub dns_alt_svc: u64,
    pub doh_blocked: u64,
    pub css_pages: u64,
    pub css_injected: u64,
    pub rewrites: u64,
    pub hls_manifests: u64,
    pub hls_live_skipped: u64,
    pub hls_segments_removed: u64,
    pub body_oversize: u64,
    pub content_decoded: u64,
    pub content_decode_fail: u64,
    pub dns_cache_hits: u64,
    pub dns_cache_misses: u64,
    /// 注意：`Status` 用 `#[serde(flatten)]` 展开本结构，同时顶层也有同名
    /// `dns_cache_entries` / `dns_cache_coalesced` 字段。若不跳过，序列化会
    /// 产出两个同名键，LuCI 只能读到后一个，口径一旦不同就会静默读错值。
    /// 这里保留 Rust 内部取值能力，输出统一由 `Status` 顶层字段负责。
    #[serde(skip)]
    pub dns_cache_entries: u64,
    /// 并发合并查询次数（同 key 的并发 miss 只打一次上游）。
    #[serde(skip)]
    pub dns_cache_coalesced: u64,
    pub dfi_block_hits: u64,
    /// 上游代理路径成功次数。
    pub upstream_proxy_ok: u64,
    /// 代理隧道建好但 TLS 握手失败后改直连的次数。
    pub proxy_tls_fallback: u64,
    /// 上游 h2 连接池命中次数（复用连接，省掉 TCP+TLS 握手）。
    #[serde(default)]
    pub upstream_pool_hit: u64,
    /// 池内连接已失效（关闭/GOAWAY）被丢弃的次数。
    #[serde(default)]
    pub upstream_pool_stale: u64,
    /// 直通链路正常中断（客户端取消/RST/管道关闭），不计入错误总数。
    #[serde(default)]
    pub passthrough_abort: u64,
    /// 证书固定学习：新增的直通主机数。
    pub learn_add: u64,
    /// 证书固定学习：命中广告承载域而跳过的主机数。
    pub learn_skip: u64,
    /// 握手级 SNI 前置阻断（Rust 边缘本地）。
    pub sni_block_local: u64,
    /// 带 SNI 的 TLS 握手尝试总数（含被 SNI 前置掐断的），作概览"过滤占比"分母。
    #[serde(default)]
    pub sni_total: u64,
    /// 80 端口非 HTTP 流量（已直通）。
    #[serde(default)]
    pub http_nonhttp: u64,
    /// 错误分类：上游失败 / 直通失败 / 报文解析失败。
    #[serde(default)]
    pub err_forward: u64,
    #[serde(default)]
    pub err_passthrough: u64,
    #[serde(default)]
    pub err_parse: u64,
    /// 证书固定预判：(客户端, 主机) 学习条数与跳过次数。
    #[serde(default)]
    pub cert_reject_learn: u64,
    #[serde(default)]
    pub cert_reject_skip: u64,
    /// 语义引擎调用/命中统计（Rust 主边缘真实值）。
    /// 键名与 Go `mitm.Status` 对齐，LuCI 无需改字段；`semantic_hit` /
    /// `semantic_bytes_*` / `semantic_max_score_milli` 为 Rust 独有补充。
    #[serde(default)]
    pub semantic_calls: u64,
    #[serde(default)]
    pub semantic_pages: u64,
    #[serde(default)]
    pub semantic_json: u64,
    #[serde(default)]
    pub semantic_scanned: u64,
    #[serde(default)]
    pub semantic_candidates: u64,
    #[serde(default)]
    pub semantic_hit: u64,
    #[serde(default)]
    pub semantic_dropped: u64,
    #[serde(default)]
    pub semantic_bytes_in: u64,
    #[serde(default)]
    pub semantic_bytes_out: u64,
    #[serde(default)]
    pub semantic_max_score_milli: u64,
    /// HTML 语义净化（块级，先删后隐）统计。
    #[serde(default)]
    pub semantic_html_pages: u64,
    #[serde(default)]
    pub semantic_html_dropped: u64,
    #[serde(default)]
    pub semantic_html_hidden: u64,
    #[serde(default)]
    pub semantic_html_shadow: u64,
    #[serde(default)]
    pub semantic_html_max_score_milli: u64,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct RecentHit {
    pub time: String,
    pub host: String,
    pub url: String,
    pub rule: String,
    pub client: String,
    pub kind: String,
    pub engine: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Trace {
    pub time: String,
    pub client: String,
    pub proto: String,
    pub host: String,
    pub url: String,
    pub action: String,
    pub rule: String,
    pub total_ms: f64,
    pub match_ms: f64,
    #[serde(default)]
    pub connect_ms: f64,
    #[serde(default)]
    pub tls_ms: f64,
    #[serde(default)]
    pub ttfb_ms: f64,
    #[serde(default)]
    pub body_ms: f64,
    #[serde(default)]
    pub rewrite_ms: f64,
    pub cache_hit: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct TopEntry {
    pub name: String,
    pub count: u64,
}

#[derive(Debug, Serialize, Default)]
pub struct Status {
    pub version: String,
    pub engine: &'static str,
    pub started_at: u64,
    pub uptime: String,
    pub instance: i64,
    pub instances: i64,
    /// 同端口接收面分片数（SO_REUSEPORT listener 个数）。1 表示单 listener。
    #[serde(default)]
    pub socket_shards: u64,
    /// H3（QUIC）UDP socket 分片数。
    #[serde(default)]
    pub h3_socket_shards: u64,
    pub listen: String,
    pub dns_listen: String,
    pub decrypt_mode: String,
    pub ech_mode: String,
    pub quic_mode: String,
    pub dns_mode: String,
    pub ca_fingerprint: String,
    pub ca_dir: String,
    pub rules: usize,
    pub net_rules: usize,
    pub css_rules: usize,
    pub counters: CountersSnapshot,
    // LuCI 直接读顶层字段；与 Go 状态文件保持同一层。
    #[serde(flatten)]
    pub totals: CountersSnapshot,
    pub engine_mode: &'static str,
    pub rust_primary: bool,
    pub rust_engine: serde_json::Value,
    pub go_engine: serde_json::Value,
    pub semantic_enabled: bool,
    pub semantic_mode: &'static str,
    /// HTML 语义净化（块级，先删后隐）的灰度档：shadow / enforce。
    #[serde(default)]
    pub semantic_html_mode: String,
    pub hls_filter: bool,
    pub hls_skip_live: bool,
    pub dns_cache_entries: u64,
    // 命中率由 Rust 自己算：Go 热备不在 DNS 路径上，它的 0 会把真实命中率盖掉。
    #[serde(default)]
    pub dns_cache_hit_rate: f64,
    #[serde(default)]
    pub dns_cache_enabled: bool,
    #[serde(default)]
    pub dns_cache_coalesced: u64,
    /// DNS-only 表（spyware/反追踪）加载的阻断域名条数。
    #[serde(default)]
    pub dns_only_domains: u64,
    /// DNS-only 表里的 `@@` 例外条数。
    #[serde(default)]
    pub dns_only_allow: u64,
    // LuCI 概览/诊断/日志页读取的运行时字段。Rust 边缘自己维护 recent/traces，
    // DFI 仍由 Go P1 进程产出，直接从 /tmp/netsanitizer-dfi/status.json 透传。
    pub dfi_enabled: bool,
    pub dfi_mode: String,
    pub dfi: Option<serde_json::Value>,
    pub dfi_block_hits: u64,
    pub dfi_block_entries: u64,
    pub dfi_block_ready: bool,
    pub recent: Vec<RecentHit>,
    pub traces: Vec<Trace>,
    pub top_hosts: Vec<TopEntry>,
    pub top_rules: Vec<TopEntry>,
    pub latency: serde_json::Value,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub cache_size: u64,
    pub cache_hit_avg_us: u64,
    pub client_aborts: u64,
    pub learned: u64,
    pub h3_requests: u64,
    pub h3_conns: u64,
    /// 与 Go 状态同名：概览页读 `h3_admitted/h3_request_started/h3_request_done`
    /// 展示“准入/开始/完成”，Rust 模式下若缺这三个键会一律显示 0。
    #[serde(default)]
    pub h3_admitted: u64,
    #[serde(default)]
    pub h3_request_started: u64,
    #[serde(default)]
    pub h3_request_done: u64,
    pub h3_errors: u64,
    /// 上游 H3 失败但已回退 h2（对客户端仍成功，不算故障）。
    #[serde(default)]
    pub h3_upstream_fail: u64,
    /// 回退 h2 后仍失败（客户端收到 502）。
    #[serde(default)]
    pub h3_fallback_failed: u64,
    pub h3_fallbacks: u64,
    pub h3_passthrough: u64,
    /// ClientHello 预解析命中直通主机后主动中止的 QUIC 握手数（客户端随后回落 TCP）。
    #[serde(default)]
    pub h3_pinned_abort: u64,
    /// 握手成功但客户端在 6s 内没发任何请求（旧逻辑会等到对端 idle 超时）。
    #[serde(default)]
    pub h3_no_request: u64,
    /// 按 SNI 的 no-request 排行（前 5，形如 `www.google.com×41`）：
    /// 用来区分"客户端 QUIC 竞速放弃"与"我们这边丢请求"。
    #[serde(default)]
    pub h3_no_request_top: Vec<String>,
    pub h3_handshake_failed: u64,
    /// 上游 H3 能力负缓存命中（该 host 上次建连超时/失败，直接走 h2）。
    #[serde(default)]
    pub h3_upstream_skip: u64,
    pub h3_last_sni: String,
    pub h3_last_reason: String,
    pub semantic_recent: Vec<serde_json::Value>,
}

pub fn rfc3339(epoch: u64) -> String {
    let days = (epoch / 86_400) as i64;
    let secs = (epoch % 86_400) as u32;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// uClibc/musl 的 localtime_r 不一定会读 /etc/TZ；启动时把 OpenWrt 的
/// `CST-8` 显式写入 TZ，保证 LuCI 的 HH:MM:SS 与 Go 状态文件一致。
pub fn init_local_tz() {
    if std::env::var_os("TZ").is_none() {
        if let Ok(v) = fs::read_to_string("/etc/TZ") {
            std::env::set_var("TZ", v.trim());
        }
    }
}

/// LuCI 的 Go 状态文件使用本地 HH:MM:SS；Rust 用 libc 取本地时区，避免额外 chrono 依赖。
pub fn hhmmss(epoch: u64) -> String {
    let t = epoch as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::localtime_r(&t, &mut tm) }.is_null() {
        return format!(
            "{:02}:{:02}:{:02}",
            (epoch / 3600) % 24,
            (epoch % 3600) / 60,
            epoch % 60
        );
    }
    format!("{:02}:{:02}:{:02}", tm.tm_hour, tm.tm_min, tm.tm_sec)
}

pub fn sha256_file(path: &Path) -> String {
    use sha2::{Digest, Sha256};
    let Ok(data) = fs::read(path) else {
        return String::new();
    };
    let mut h = Sha256::new();
    h.update(&data);
    format!("{:x}", h.finalize())
}

pub fn write_atomic(path: &str, value: &Status) -> io::Result<()> {
    let json = serde_json::to_vec_pretty(value)?;
    let tmp = format!("{path}.tmp");
    fs::write(&tmp, json)?;
    fs::rename(&tmp, path)
}

/// 写入已经组装好的 JSON（Rust 状态 + Go 编排面字段合并后）。
pub fn write_atomic_value(path: &str, value: &serde_json::Value) -> io::Result<()> {
    let json = serde_json::to_vec_pretty(value)?;
    let tmp = format!("{path}.tmp");
    fs::write(&tmp, json)?;
    fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_formats_as_rfc3339() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_700_000_000), "2023-11-14T22:13:20Z");
    }
}
