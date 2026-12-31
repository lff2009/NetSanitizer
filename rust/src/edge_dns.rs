//! Rust 边缘 DNS：UDP/TCP 15353 转发、纯域名前置阻断、HTTPS/SVCB 参数清洗。
//!
//! 行为与 Go `internal/dnsstrip` 对齐到生产必需的部分：
//! - 命中纯域名规则、DNS-only 表（spyware/反追踪）或 DoH 端点时返回
//!   NXDOMAIN，客户端不再发起 TLS；
//! - **显式直通优先**：passthrough.list / 证书固定学习表 / 内置兼容名单里的
//!   域在 DNS 层绝不拦（与 Go `policy.ExplicitPassthrough` 同口径），否则会出现
//!   “HTTP 层放行、DNS 层 NXDOMAIN”的假故障；
//! - 判定只用纯域名表三态（`DnsVerdict`），不走完整 `match_request`：DNS 层
//!   没有 path/类型/来源页语义，用假 URL 参与匹配会误判，也白费候选集+正则；
//! - 响应里的 CNAME 链逐级查询（不再只看第一跳），命中任一环即 NXDOMAIN；
//! - 转发上游前不改写请求；响应里的 SVCB/HTTPS 记录把 `ech` 与含 `h3` 的
//!   `alpn` 参数键改成未知键（保持报文长度不变，避免压缩指针失效）；
//! - UDP 与 TCP 同端口，dnsmasq 的 15353 可通过 nft output redirect 到这里。
//!
//! 与 Go `internal/dnsstrip` 对齐但 Rust 侧此前缺失的三块已补齐：
//! - **EDNS MAC**：dnsmasq `add-mac` 会把客户端 MAC 放进 option 65001，转发上游前
//!   必须删掉（否则 MAC 泄露给公共 DNS），同时可还原成 `host (ip)` 供安全观察归属；
//! - **CNAME 共享表**：把 `host → CNAME 最终目标` 定期落盘，HTTP 层据此参与
//!   `match_request_cnames`，堵住 CNAME cloaking；
//! - **DNS 安全观察**：`dns_security` 只打分（默认 shadow），命中阈值才在 block 模式阻断。

use netsanitizer_engine::dns_security::Monitor as DnsSecurity;
use netsanitizer_engine::network::DnsVerdict;
use netsanitizer_engine::RuleSet;
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::RData;
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinSet;

use crate::edge_status::Counters;

const TYPE_SVCB: u16 = 64;
const TYPE_HTTPS: u16 = 65;
const TYPE_OPT: u16 = 41;
const EDNS_OPT_MAC: u16 = 65001;
const KEY_ALPN: u16 = 1;
const KEY_ECH: u16 = 5;
const UNKNOWN_KEY: u16 = 0xffff;
/// CNAME 命中阻断后的负缓存 TTL：阻断结论确定，缓存 2 分钟避免反复回源。
const CNAME_BLOCK_TTL: u32 = 120;
/// 负响应（NXDOMAIN/NODATA）缓存 TTL：不存在/无记录的结论比正记录稳定，
/// 太短会被长尾域名反复回源拉低命中率。
const NEG_TTL: u32 = 60;
/// CNAME 共享表的条目上限（每实例），防止长跑无界增长。
const CNAME_MAP_CAP: usize = 8192;
/// 单次上游交换的整体硬超时。
const EXCHANGE_TIMEOUT_MS: u64 = 2500;


pub struct DnsServer {
    pub rules: Arc<RuleSet>,
    pub upstreams: Vec<SocketAddr>,
    pub counters: Arc<Counters>,
    cache: Mutex<DnsCache>,
    /// 直接记录最近解析成功的域名->IP；不依赖缓存 TTL，避免短 TTL/负响应
    /// 在 30 秒导出周期内已经过期，DFI 永远看到空 map。
    map_hosts: Mutex<HostMap>,
    /// 同一 (name,qtype) 的并发 miss 只打一次上游，其余请求等结果合并返回。
    inflight: Mutex<HashMap<(String, u16), Arc<Inflight>>>,
    /// 为 Some 时每 30 秒导出域名->IP 映射。默认关闭，避免与仍在运行的 Go
    /// 实例争写同一份 /tmp/netsanitizer-dns-map.json。
    map_path: Option<String>,
    /// 显式直通判断（passthrough.list + 学习直通 + 内置兼容名单）。
    /// 直通域在 DNS 层必须放行，否则「HTTP 放行、DNS NXDOMAIN」会制造假故障。
    bypass: Option<Arc<dyn Fn(&str) -> bool + Send + Sync>>,
    /// 只在 DNS 层生效的拦截表（spyware/反追踪，几十万条）。
    dns_only: Option<Arc<netsanitizer_engine::dns_only::Manager>>,
    /// DoH 端点封锁开关（与 Go `SetDoHBlock` 同口径）。
    doh_block: bool,
    /// 握手级 SNI 精确阻断名单（`sni_block.txt` 去掉 `||…^` 后的 host）。
    /// TLS 层优先级是 **sni_block > passthrough > 规则**，DNS 层必须同序，
    /// 否则 `ad-sign.byteimg.com` 这类精确广告子域会被整域直通提前放行。
    sni_block: Vec<String>,
    /// MAC → 局域网标签解析，用于安全观察的客户端归属。
    clients: Option<Arc<netsanitizer_engine::clientid::Resolver>>,
    /// DNS 安全观察（DGA/隧道/NXDOMAIN 洪泛/rebinding），默认 shadow。
    security: Option<Arc<DnsSecurity>>,
    /// `host → CNAME 最终目标`，定期落盘供 HTTP 层参与别名匹配。
    cname_map: Mutex<HashMap<String, String>>,
    cname_path: Option<String>,
    /// EDNS MAC 剥离次数（隐私修复的可观测指标）。
    edns_mac_stripped: Arc<std::sync::atomic::AtomicU64>,
}

/// 并发合并的等待槽：leader 查到结果后写入 `result` 并置 `done`，
/// follower 轮询到 done 就复用（失败则自己补查一次）。
#[derive(Default)]
struct Inflight {
    result: Mutex<Option<Vec<u8>>>,
    done: std::sync::atomic::AtomicBool,
}

struct CacheEntry {
    bytes: Vec<u8>,
    stored: Instant,
    ttl: u32,
}

/// 域名->IP 映射表。以前超限时用 `HashMap::keys().next()` 随机踢一个，
/// 长时间运行会把活跃域名踢掉；改为按插入顺序 FIFO 驱逐。
struct HostMap {
    map: HashMap<String, Vec<String>>,
    order: VecDeque<String>,
    cap: usize,
}

impl HostMap {
    fn new(cap: usize) -> Self {
        Self { map: HashMap::new(), order: VecDeque::new(), cap }
    }

    fn remember(&mut self, name: &str, ips: Vec<String>) {
        if ips.is_empty() {
            return;
        }
        if let Some(slot) = self.map.get_mut(name) {
            for ip in ips {
                if !slot.contains(&ip) {
                    slot.push(ip);
                }
            }
            return;
        }
        while self.map.len() >= self.cap {
            match self.order.pop_front() {
                Some(old) => {
                    self.map.remove(&old);
                }
                None => break,
            }
        }
        self.order.push_back(name.to_string());
        self.map.insert(name.to_string(), ips);
    }

    fn snapshot(&self) -> HashMap<String, Vec<String>> {
        self.map.clone()
    }
}

struct DnsCache {
    map: HashMap<(String, u16), CacheEntry>,
    order: VecDeque<(String, u16)>,
    cap: usize,
}

impl DnsCache {
    fn new(cap: usize) -> Self {
        Self { map: HashMap::new(), order: VecDeque::new(), cap }
    }

    fn get(&mut self, key: &(String, u16), id: u16) -> Option<Vec<u8>> {
        let entry = self.map.get(key)?;
        let elapsed = entry.stored.elapsed().as_secs() as u32;
        if elapsed >= entry.ttl {
            self.map.remove(key);
            return None;
        }
        let mut msg = Message::from_vec(&entry.bytes).ok()?;
        msg.metadata.id = id;
        let mut expired = false;
        let mut apply = |recs: &mut [hickory_proto::rr::Record]| {
            for rr in recs.iter_mut() {
                let ttl = rr.ttl;
                if ttl <= elapsed {
                    expired = true;
                } else {
                    rr.ttl = ttl - elapsed;
                }
            }
        };
        apply(&mut msg.answers);
        // 负响应才看 authority；正常正响应的 authority/SOA 可能带 TTL 0，
        // 不能让它把有效 A/AAAA 记录整条判过期，否则命中率会被压成 0。
        if msg.answers.is_empty() {
            apply(&mut msg.authorities);
        }
        if expired {
            self.map.remove(key);
            return None;
        }
        msg.to_vec().ok()
    }

    fn len(&self) -> usize {
        self.map.len()
    }

    fn put(&mut self, key: (String, u16), bytes: Vec<u8>, ttl: u32) {
        if ttl == 0 || bytes.is_empty() {
            return;
        }
        if !self.map.contains_key(&key) {
            if self.map.len() >= self.cap {
                if let Some(old) = self.order.pop_front() {
                    self.map.remove(&old);
                }
            }
            self.order.push_back(key.clone());
        }
        self.map.insert(key, CacheEntry { bytes, stored: Instant::now(), ttl });
    }
}

fn active_edge_is_rust() -> bool {
    match std::fs::read_to_string("/tmp/netsanitizer-edge-active") {
        Ok(s) => s.trim().eq_ignore_ascii_case("rust"),
        Err(_) => true,
    }
}

/// 内置 DoH 端点（与 Go `dnsstrip.DefaultDoHHosts` 同份，含 Firefox Canary）。
/// 这些域名一旦解析成功，客户端就会把全部查询改走 DoH，DNS/SNI 过滤同时失效。
const BUILTIN_DOH_HOSTS: &[&str] = &[
    "use-application-dns.net",
    "dns.google",
    "dns.google.com",
    "cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    "one.one.one.one",
    "doh.opendns.com",
    "dns.quad9.net",
    "doh.mullvad.net",
    "doh.cleanbrowsing.org",
    "dns.nextdns.io",
    "firefox.dns.nextdns.io",
    "doh.pub",
    "doh.alidns.com",
    "doh.360.cn",
];

/// 精确匹配 + 后缀匹配（`x.dns.google` 也算 DoH 端点）。
fn is_doh_host(name: &str) -> bool {
    let h = name.trim_end_matches('.');
    if h.is_empty() {
        return false;
    }
    BUILTIN_DOH_HOSTS.iter().any(|d| {
        h == *d
            || h.strip_suffix(d)
                .map(|p| p.ends_with('.'))
                .unwrap_or(false)
    })
}

/// CNAME 链阻断判定。
///
/// 以前只看 answers 里第一跳 CNAME 的 target，`a.b → c.d → tracker.evil`
/// 这种两级跳转就绕过去了。现在按 owner→target 建边，从响应里出现的每个
/// CNAME owner 出发沿链走到头（最多 8 跳，防环），每一跳都交给 `blocked`
/// 判定，命中任一环即阻断。
fn cname_blocked<F: Fn(&str) -> bool>(msg: &Message, blocked: F) -> Option<String> {
    if msg.answers.is_empty() {
        return None;
    }
    let mut edges: Vec<(String, String)> = Vec::new();
    for rr in &msg.answers {
        if let RData::CNAME(c) = &rr.data {
            let owner = rr.name.to_string().trim_end_matches('.').to_ascii_lowercase();
            let target = c.0.to_string().trim_end_matches('.').to_ascii_lowercase();
            if !target.is_empty() {
                edges.push((owner, target));
            }
        }
    }
    if edges.is_empty() {
        return None;
    }
    for (_, target) in &edges {
        let mut cur = target.clone();
        for _ in 0..8 {
            if blocked(&cur) {
                return Some(cur);
            }
            match edges.iter().find(|(owner, _)| owner == &cur) {
                Some((_, next)) => cur = next.clone(),
                None => break,
            }
        }
    }
    None
}

/// DNS 记录类型的短名，用于事件流里的 URL 字段（`dns:A` / `dns:HTTPS`）。
fn type_name(qtype: u16) -> &'static str {
    match qtype {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        64 => "SVCB",
        65 => "HTTPS",
        _ => "OTHER",
    }
}

/// 取 CNAME 链尾目标：从响应里的第一条 CNAME 出发沿链走到头。
/// 返回 None 表示响应里没有 CNAME（普通 A/AAAA 应答）。
fn cname_target(msg: &Message, qname: &str) -> Option<String> {
    let mut edges: Vec<(String, String)> = Vec::new();
    for rr in &msg.answers {
        if let RData::CNAME(c) = &rr.data {
            let owner = rr.name.to_string().trim_end_matches('.').to_ascii_lowercase();
            let target = c.0.to_string().trim_end_matches('.').to_ascii_lowercase();
            if !target.is_empty() {
                edges.push((owner, target));
            }
        }
    }
    let (_, first) = edges.iter().find(|(owner, _)| owner == qname)?;
    let mut cur = first.clone();
    for _ in 0..8 {
        match edges.iter().find(|(owner, _)| owner == &cur) {
            Some((_, next)) => cur = next.clone(),
            None => break,
        }
    }
    if cur == qname {
        None
    } else {
        Some(cur)
    }
}

fn ips_from_msg(msg: &Message) -> Vec<String> {
    let mut ips = Vec::new();

    for rr in &msg.answers {
        match &rr.data {
            RData::A(a) => ips.push(a.0.to_string()),
            RData::AAAA(a) => ips.push(a.0.to_string()),
            _ => {}
        }
    }
    ips
}

fn msg_ttl(msg: &Message) -> u32 {
    let mut ttl = u32::MAX;
    // 正响应以 answer TTL 为准；authority 里的 SOA/NS 只用于负响应，
    // 其中常见 TTL 0，直接参与 min 会让缓存只活 1 秒。
    for rr in msg.answers.iter() {
        ttl = ttl.min(rr.ttl);
    }
    let negative = msg.answers.is_empty();
    if ttl == u32::MAX {
        for rr in msg.authorities.iter() {
            ttl = ttl.min(rr.ttl);
        }
    }
    if ttl == u32::MAX {
        // 无 answer 也无 authority（NODATA/NXDOMAIN 精简应答）：按负缓存处理。
        if negative {
            NEG_TTL
        } else {
            30
        }
    } else if ttl == 0 {
        // 负响应 TTL 0 是常态（SOA minimum=0 的权威很常见），
        // 若不缓存，不存在的域名每次都要回源，命中率被长尾 NXDOMAIN 拉低。
        if negative {
            NEG_TTL
        } else {
            // 正响应 TTL 0 = 明确"不要缓存"（动态域名/部分 CDN），保持原样不缓存。
            0
        }
    } else if negative {
        // 负缓存下限 60s、上限 30min：NXDOMAIN 结论比正记录稳定，过度保守只会放大回源。
        ttl.clamp(NEG_TTL, 1800)
    } else {
        ttl.min(1800).max(5)
    }
}

impl DnsServer {
    /// 记录一次 DNS 响应里的 A/AAAA，供 DFI 反向标签使用。
    /// 缓存命中也记录，避免短 TTL/缓存命中导致 30 秒导出窗口内表为空。
    fn remember_ips(&self, name: &str, msg: &Message) {
        let ips = ips_from_msg(msg);
        if ips.is_empty() {
            return;
        }
        if let Ok(mut m) = self.map_hosts.lock() {
            m.remember(name, ips);
        }
    }

    pub fn new(
        rules: Arc<RuleSet>,
        upstreams: Vec<SocketAddr>,
        counters: Arc<Counters>,
        map_path: Option<String>,
    ) -> Self {
        Self {
            rules,
            upstreams,
            counters,
            cache: Mutex::new(DnsCache::new(2048)),
            map_hosts: Mutex::new(HostMap::new(4096)),
            inflight: Mutex::new(HashMap::new()),
            map_path: map_path.filter(|p| !p.is_empty()),
            bypass: None,
            dns_only: None,
            doh_block: true,
            sni_block: Vec::new(),
            clients: None,
            security: None,
            cname_map: Mutex::new(HashMap::new()),
            cname_path: None,
            edns_mac_stripped: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        }
    }

    /// 握手级 SNI 精确阻断名单：DNS 层优先级最高的拦截来源。
    pub fn with_sni_block(mut self, list: Vec<String>) -> Self {
        self.sni_block = list;
        self
    }

    /// 挂上 MAC → 局域网标签解析（dnsmasq `add-mac` 场景）。
    pub fn with_clients(mut self, r: Arc<netsanitizer_engine::clientid::Resolver>) -> Self {
        self.clients = Some(r);
        self
    }

    /// 挂上 DNS 安全观察（默认 shadow，只打分不拦）。
    pub fn with_security(mut self, s: Arc<DnsSecurity>) -> Self {
        self.security = Some(s);
        self
    }

    /// 挂上 CNAME 共享表落盘路径（每实例一个文件，HTTP 层读取全部实例文件）。
    pub fn with_cname_sink(mut self, path: String) -> Self {
        self.cname_path = if path.trim().is_empty() { None } else { Some(path) };
        self
    }

    /// EDNS MAC 剥离计数，供状态/诊断读取。
    pub fn edns_mac_stripped(&self) -> Arc<std::sync::atomic::AtomicU64> {
        self.edns_mac_stripped.clone()
    }

    /// 挂上直通判断：命中即在 DNS 层直接放行（不查规则、不查 DNS-only 表）。
    pub fn with_bypass(mut self, bypass: Arc<dyn Fn(&str) -> bool + Send + Sync>) -> Self {
        self.bypass = Some(bypass);
        self
    }

    /// 挂上 DNS-only 拦截表（spyware/反追踪）。
    pub fn with_dns_only(mut self, mgr: Arc<netsanitizer_engine::dns_only::Manager>) -> Self {
        self.dns_only = Some(mgr);
        self
    }

    pub fn set_doh_block(&mut self, on: bool) {
        self.doh_block = on;
    }

    /// 显式直通判定（passthrough.list + 学习直通 + 内置兼容名单）。
    fn is_bypass(&self, host: &str) -> bool {
        match &self.bypass {
            Some(bp) => bp(host),
            None => false,
        }
    }

    /// 域名是否应在 DNS 层被拦。
    ///
    /// 优先级与 TLS 层严格一致：**sni_block 精确 host > 显式直通 > 规则三态 > DNS-only 表**。
    /// sni_block 必须排在直通之前，否则 `builtin_passthrough` 里的整域（如 `byteimg.com`）
    /// 会把 `p3-ad-sign.byteimg.com` 这类精确广告子域提前放行，只能等客户端发完
    /// TLS 再靠握手级兜底拦，白白多一次解析+握手。
    fn dns_block_rule(&self, host: &str) -> Option<String> {
        let h = host.trim().trim_end_matches('.');
        if h.is_empty() {
            return None;
        }
        if !self.sni_block.is_empty() {
            let lower = h.to_ascii_lowercase();
            if self.sni_block.iter().any(|s| s == &lower) {
                return Some(format!("sni-block:{lower}"));
            }
        }
        if self.is_bypass(h) {
            return None;
        }
        match self.rules.dns_verdict(h) {
            // 命中阻断规则：NXDOMAIN。这里刻意不看 path/类型——DNS 层没有这些语义。
            DnsVerdict::Block(src) => return Some(src),
            // 命中 @@ 例外：DNS-only 表也不得再拦，否则跨层放行失效。
            DnsVerdict::Allow => return None,
            DnsVerdict::None => {}
        }
        if let Some(mgr) = &self.dns_only {
            if let Some(src) = mgr.match_host(h) {
                self.counters.dns_only_block.fetch_add(1, Ordering::Relaxed);
                return Some(src);
            }
        }
        None
    }

    pub async fn serve(self: Arc<Self>, addr: SocketAddr) -> Result<(), String> {
        let udp = UdpSocket::bind(addr)
            .await
            .map_err(|e| format!("bind dns udp {addr}: {e}"))?;
        let tcp = TcpListener::bind(addr)
            .await
            .map_err(|e| format!("bind dns tcp {addr}: {e}"))?;

        if let Some(path) = self.map_path.clone() {
            let srv = self.clone();
            tokio::spawn(async move { srv.dump_map_loop(path).await });
        }
        if let Some(path) = self.cname_path.clone() {
            // 目录不存在时落盘会静默失败（tmp 写不进 → rename 不执行），
            // 共享表就永远只有内存态，跨实例 CNAME 追踪失效。
            if let Some(dir) = std::path::Path::new(&path).parent() {
                if !dir.as_os_str().is_empty() {
                    let _ = std::fs::create_dir_all(dir);
                }
            }
            let srv = self.clone();
            tokio::spawn(async move { srv.dump_cname_loop(path).await });
        }
        let udp_srv = self.clone();
        tokio::spawn(async move {
            udp_srv.serve_udp(Arc::new(udp)).await;
        });
        let tcp_srv = self;
        tokio::spawn(async move {
            tcp_srv.serve_tcp(tcp).await;
        });
        Ok(())
    }

    async fn dump_map_loop(self: Arc<Self>, path: String) {        loop {
            // 双边缘热备时只允许当前 active 边缘写 map，避免 Go 的空缓存
            // 覆盖 Rust 的真实映射（这正是 DFI host 一直为 0 的原因）。
            if !active_edge_is_rust() {
                tokio::time::sleep(Duration::from_secs(30)).await;
                continue;
            }
            let hosts = match self.map_hosts.lock() {
                Ok(m) => m.snapshot(),
                Err(_) => HashMap::new(),
            };
            let doc = serde_json::json!({
                "updated_at": crate::edge_status::rfc3339(crate::edge_status::now_epoch()),
                "hosts": hosts,
            });
            if let Ok(bytes) = serde_json::to_vec_pretty(&doc) {
                let tmp = format!("{path}.tmp");
                if tokio::fs::write(&tmp, bytes).await.is_ok() {
                    let _ = tokio::fs::rename(&tmp, &path).await;
                }
            }
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    }

    /// 把 `host → CNAME 尾目标` 定期落盘（每实例一个文件）。HTTP 层会扫描
    /// `/tmp/netsanitizer-cname-*.json` 汇总成别名表，让写在 CNAME 目标上的规则也能命中。
    async fn dump_cname_loop(self: Arc<Self>, path: String) {
        loop {
            if !active_edge_is_rust() {
                tokio::time::sleep(Duration::from_secs(15)).await;
                continue;
            }
            let map = match self.cname_map.lock() {
                Ok(m) => m.clone(),
                Err(e) => e.into_inner().clone(),
            };
            let doc = serde_json::json!({
                "updated_at": crate::edge_status::rfc3339(crate::edge_status::now_epoch()),
                "aliases": map,
            });
            if let Ok(bytes) = serde_json::to_vec(&doc) {
                let tmp = format!("{path}.tmp");
                match tokio::fs::write(&tmp, bytes).await {
                    Ok(()) => {
                        let _ = tokio::fs::rename(&tmp, &path).await;
                    }
                    Err(e) => eprintln!("netsanitizer-edge dns: cname dump {tmp}: {e}"),
                }
            }
            tokio::time::sleep(Duration::from_secs(15)).await;
        }
    }

    async fn serve_udp(self: Arc<Self>, socket: Arc<UdpSocket>) {
        let mut buf = vec![0u8; 4096];
        loop {
            let (n, peer) = match socket.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("netsanitizer-edge dns: udp recv: {e}");
                    continue;
                }
            };
            let req = buf[..n].to_vec();
            let srv = self.clone();
            let socket = socket.clone();
            tokio::spawn(async move {
                if let Some(resp) = srv.handle(&req).await {
                    let _ = socket.send_to(&resp, peer).await;
                }
            });
        }
    }

    async fn serve_tcp(self: Arc<Self>, listener: TcpListener) {
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("netsanitizer-edge dns: tcp accept: {e}");
                    continue;
                }
            };
            let srv = self.clone();
            tokio::spawn(async move {
                srv.handle_tcp(stream).await;
            });
        }
    }

    async fn handle_tcp(&self, mut stream: TcpStream) {
        loop {
            let mut len = [0u8; 2];
            if stream.read_exact(&mut len).await.is_err() {
                return;
            }
            let size = u16::from_be_bytes(len) as usize;
            if size == 0 || size > 8192 {
                return;
            }
            let mut req = vec![0u8; size];
            if stream.read_exact(&mut req).await.is_err() {
                return;
            }
            let Some(resp) = self.handle(&req).await else {
                return;
            };
            let mut out = Vec::with_capacity(resp.len() + 2);
            out.extend_from_slice(&(resp.len() as u16).to_be_bytes());
            out.extend_from_slice(&resp);
            if stream.write_all(&out).await.is_err() {
                return;
            }
        }
    }

    pub async fn handle(&self, req: &[u8]) -> Option<Vec<u8>> {
        self.counters.dns_queries.fetch_add(1, Ordering::Relaxed);
        let q = parse_question(req)?;
        let name = q.name.trim_end_matches('.').to_ascii_lowercase();

        // 0) EDNS MAC（dnsmasq `add-mac` 的 option 65001）必须在转发前剥离：
        //    否则客户端 MAC 会被送到公共上游 DNS，且带 OPT 的报文无法参与共享缓存。
        //    顺手还原成 `host (ip)` 标签，供 DNS 安全观察的客户端归属使用。
        let (forward_req, client_label) = prepare_request(req, self.clients.as_deref());
        if forward_req.len() != req.len() {
            self.edns_mac_stripped.fetch_add(1, Ordering::Relaxed);
        }

        let bypassed = self.is_bypass(&name);
        // 1) DoH 端点（含 Firefox Canary）：直接 NXDOMAIN。客户端一旦用 DoH，
        //    后续所有 HTTPS/SNI 过滤都会被绕过。显式直通的域仍按用户意图放行
        //    （与"显式直通优先"口径一致），除此之外排在任何规则判定之前。
        if !bypassed && self.doh_block && is_doh_host(&name) {
            self.counters.doh_blocked.fetch_add(1, Ordering::Relaxed);
            return Some(nxdomain(req, q.qend));
        }
        // 2) sni_block > 直通 > 纯域名三态 > DNS-only 表（优先级与 TLS 层一致）。
        if let Some(src) = self.dns_block_rule(&name) {
            self.counters.dns_block.fetch_add(1, Ordering::Relaxed);
            // DNS 层的拦截以前只在计数里体现，界面完全看不到——手机端尤其明显。
            crate::log_event(
                "dns",
                "rust",
                &name,
                &format!("dns:{}", type_name(q.qtype)),
                &src,
                &client_label,
            );
            return Some(nxdomain(req, q.qend));
        }
        // 3) DNS 安全观察：shadow 只打分，block 模式才在超阈值时阻断。
        if let Some(sec) = &self.security {
            if sec.enabled() {
                let d = sec.query(&name, q.qtype, &client_label);
                if d.block {
                    self.counters.dns_security_block.fetch_add(1, Ordering::Relaxed);
                    eprintln!("netsanitizer-edge dns-security: block {name} score={} {}", d.score, d.reason);
                    crate::log_event(
                        "dns-sec",
                        "rust",
                        &name,
                        &format!("dns:{}", type_name(q.qtype)),
                        &format!("dns-security:{}", d.score),
                        &client_label,
                    );
                    return Some(nxdomain(req, q.qend));
                }
            }
        }

        let key = (name.clone(), q.qtype);
        if let Ok(mut c) = self.cache.lock() {
            if let Some(v) = c.get(&key, q.id) {
                self.counters.dns_cache_hits.fetch_add(1, Ordering::Relaxed);
                self.counters.dns_cache_entries.store(c.len() as u64, Ordering::Relaxed);
                if let Ok(msg) = Message::from_vec(&v) {
                    self.remember_ips(&name, &msg);
                }
                return Some(v);
            }
            self.counters.dns_cache_entries.store(c.len() as u64, Ordering::Relaxed);
        }
        self.counters.dns_cache_misses.fetch_add(1, Ordering::Relaxed);

        // 并发合并：同一 (name,qtype) 同时 miss 时只让一个请求打上游，
        // 其余等它的结果复用（DNS 报文 id 在头部前 2 字节，改写即可）。
        // 以前每个并发 miss 都会 fan-out 到所有上游，浏览器同时发 A+AAAA
        // 或首屏多子域时会把上游查询放大好几倍。
        let (slot, leader) = match self.inflight.lock() {
            Ok(mut map) => match map.get(&key) {
                Some(inf) => (inf.clone(), false),
                None => {
                    let inf = Arc::new(Inflight::default());
                    map.insert(key.clone(), inf.clone());
                    (inf, true)
                }
            },
            Err(_) => (Arc::new(Inflight::default()), true),
        };
        if !leader {
            let deadline = Instant::now() + Duration::from_millis(2500);
            loop {
                if let Some(bytes) = slot.result.lock().ok().and_then(|g| g.clone()) {
                    self.counters.dns_cache_coalesced.fetch_add(1, Ordering::Relaxed);
                    if let Ok(msg) = Message::from_vec(&bytes) {
                        self.remember_ips(&name, &msg);
                    }
                    return Some(rewrite_id(&bytes, q.id));
                }
                if slot.done.load(Ordering::Acquire) || Instant::now() >= deadline {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            // leader 失败/超时：自己补查一次，不走合并。
        }

        let mut resp = match self.exchange(&forward_req).await {
            Some(v) => v,
            None => {
                slot.done.store(true, Ordering::Release);
                if leader {
                    if let Ok(mut map) = self.inflight.lock() {
                        map.remove(&key);
                    }
                }
                return None;
            }
        };
        if leader {
            if let Ok(mut r) = slot.result.lock() {
                *r = Some(resp.clone());
            }
            slot.done.store(true, Ordering::Release);
            if let Ok(mut map) = self.inflight.lock() {
                map.remove(&key);
            }
        }
        if q.qtype == TYPE_SVCB || q.qtype == TYPE_HTTPS {
            if strip_svc_params(&mut resp) {
                self.counters.dns_stripped.fetch_add(1, Ordering::Relaxed);
            }
        }
        if let Ok(msg) = Message::from_vec(&resp) {
            self.remember_ips(&name, &msg);
            // CNAME 链逐级查询：只看第一跳会被 `a.b → c.d → tracker.evil` 绕过。
            if let Some(hit) = cname_blocked(&msg, |h| self.dns_block_rule(h).is_some()) {
                self.counters.dns_block.fetch_add(1, Ordering::Relaxed);
                crate::log_event(
                    "dns",
                    "rust",
                    &name,
                    &format!("dns:{} -> {}", type_name(q.qtype), hit),
                    "cname-chain",
                    &client_label,
                );
                // 命中的是解析结果而不是域名表，只能在拿到响应后才知道；
                // 不缓存的话同一域名每次都要回源，多实例下上游压力翻倍。
                // 用自建 NXDOMAIN 顶替真实响应缓存 120 秒（阻断本身是确定结论）。
                let neg = nxdomain(req, q.qend);
                if let Ok(mut c) = self.cache.lock() {
                    c.put(key, neg.clone(), CNAME_BLOCK_TTL);
                    self.counters.dns_cache_entries.store(c.len() as u64, Ordering::Relaxed);
                }
                return Some(neg);
            }
            // CNAME cloaking 的观测数据：把 host → 链尾目标记进共享表，HTTP 层
            // 会用它参与 `match_request_cnames`，这样只写在 CNAME 目标上的规则也能命中。
            if let Some(target) = cname_target(&msg, &name) {
                if let Ok(mut m) = self.cname_map.lock() {
                    if m.len() >= CNAME_MAP_CAP && !m.contains_key(&name) {
                        if let Some(k) = m.keys().next().cloned() {
                            m.remove(&k);
                        }
                    }
                    m.insert(name.clone(), target);
                }
            }
            // DNS 安全观察的应答侧：发现 public+private 同时出现即 DNS rebinding。
            if let Some(sec) = &self.security {
                if sec.enabled() {
                    let rcode: u32 = if msg.response_code == ResponseCode::NXDomain { 3 } else { 0 };
                    let ips = ips_from_msg(&msg);
                    let d = sec.answer(&name, q.qtype, &client_label, rcode, &ips);
                    if d.block {
                        self.counters.dns_security_block.fetch_add(1, Ordering::Relaxed);
                        eprintln!(
                            "netsanitizer-edge dns-security: block answer {name} score={} {}",
                            d.score, d.reason
                        );
                        crate::log_event(
                            "dns-sec",
                            "rust",
                            &name,
                            &format!("dns:{}", type_name(q.qtype)),
                            &format!("dns-security:{}", d.score),
                            &client_label,
                        );
                        return Some(nxdomain(req, q.qend));
                    }
                }
            }
            if !msg.metadata.truncation {
                let ttl = msg_ttl(&msg);
                if let Ok(mut c) = self.cache.lock() {
                    c.put(key, resp.clone(), ttl);
                    self.counters.dns_cache_entries.store(c.len() as u64, Ordering::Relaxed);
                }
            }
        }
        Some(resp)
    }

    async fn exchange(&self, req: &[u8]) -> Option<Vec<u8>> {
        if self.upstreams.is_empty() {
            return None;
        }
        let req = req.to_vec();
        // 整体硬超时：单路 udp_query 有 2s 超时，但多上游并发时最后一路可能拖到最后，
        // 客户端早已重传。2.5s 是 dnsmasq 默认 timeout 的一半，留出余量。
        let fut = async move {
            let mut set = JoinSet::new();
            let req_ref = req.clone();
            for up in &self.upstreams {
                let up = *up;
                let req = req.clone();
                set.spawn(async move { udp_query(up, &req).await });
            }
            while let Some(joined) = set.join_next().await {
                if let Ok(Some(resp)) = joined {
                    // 校验事务 id 与 QR 位（只认响应），避免把伪造/串号报文当结果。
                    if resp.len() >= 12 && resp[0..2] == req_ref[0..2] && resp[2] & 0x80 != 0 {
                        set.abort_all();
                        return Some(resp);
                    }
                }
            }
            None
        };
        tokio::time::timeout(Duration::from_millis(EXCHANGE_TIMEOUT_MS), fut)
            .await
            .ok()
            .flatten()
    }
}

async fn udp_query(upstream: SocketAddr, req: &[u8]) -> Option<Vec<u8>> {
    let bind = if upstream.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    let socket = UdpSocket::bind(bind).await.ok()?;
    socket.connect(upstream).await.ok()?;
    socket.send(req).await.ok()?;
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(2), socket.recv(&mut buf))
        .await
        .ok()?
        .ok()?;
    buf.truncate(n);
    Some(buf)
}

struct Question {
    id: u16,
    name: String,
    qtype: u16,
    qend: usize,
}

fn parse_question(msg: &[u8]) -> Option<Question> {
    if msg.len() < 12 || u16::from_be_bytes([msg[4], msg[5]]) == 0 {
        return None;
    }
    let mut off = 12usize;
    let mut labels = Vec::new();
    loop {
        if off >= msg.len() {
            return None;
        }
        let c = msg[off];
        if c == 0 {
            off += 1;
            break;
        }
        if c & 0xc0 != 0 || off + 1 + c as usize > msg.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&msg[off + 1..off + 1 + c as usize]).into_owned());
        off += 1 + c as usize;
    }
    if off + 4 > msg.len() {
        return None;
    }
    Some(Question {
        id: u16::from_be_bytes([msg[0], msg[1]]),
        name: labels.join("."),
        qtype: u16::from_be_bytes([msg[off], msg[off + 1]]),
        qend: off + 4,
    })
}

fn nxdomain(req: &[u8], qend: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(qend);
    out.extend_from_slice(&req[..qend]);
    if out.len() < 12 {
        return out;
    }
    // QR=1, RD 保留，RA=1, RCODE=3 (NXDOMAIN)
    out[2] = 0x81;
    out[3] = (out[3] & 0x01) | 0x80 | 0x03;
    out[4..6].copy_from_slice(&1u16.to_be_bytes());
    out[6..12].fill(0);
    out
}

/// 复用别处拿到的响应时改写 DNS 事务 id（id 恒在报文头前 2 字节）。
fn rewrite_id(bytes: &[u8], id: u16) -> Vec<u8> {
    let mut out = bytes.to_vec();
    if out.len() >= 2 {
        out[0..2].copy_from_slice(&id.to_be_bytes());
    }
    out
}

/// OPT 在报文里的位置：rdlen 字段偏移、payload 起止。
struct OptRecord {
    rdlen_pos: usize,
    payload_start: usize,
    payload_end: usize,
}

/// 在 additional 段找 OPT（type=41）。answer/authority 先跳过。
fn find_opt(msg: &[u8]) -> Option<OptRecord> {
    if msg.len() < 12 {
        return None;
    }
    let qd = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let an = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let ns = u16::from_be_bytes([msg[8], msg[9]]) as usize;
    let ar = u16::from_be_bytes([msg[10], msg[11]]) as usize;
    if qd < 1 || ar < 1 {
        return None;
    }
    let mut off = 12usize;
    for _ in 0..qd {
        off = skip_name(msg, off)?;
        off += 4;
        if off > msg.len() {
            return None;
        }
    }
    for _ in 0..(an + ns) {
        off = skip_name(msg, off)?;
        if off + 10 > msg.len() {
            return None;
        }
        let rdlen = u16::from_be_bytes([msg[off + 8], msg[off + 9]]) as usize;
        off += 10 + rdlen;
        if off > msg.len() {
            return None;
        }
    }
    for _ in 0..ar {
        off = skip_name(msg, off)?;
        if off + 10 > msg.len() {
            return None;
        }
        let typ = u16::from_be_bytes([msg[off], msg[off + 1]]);
        let rdlen_pos = off + 8;
        let rdlen = u16::from_be_bytes([msg[rdlen_pos], msg[rdlen_pos + 1]]) as usize;
        let payload_start = off + 10;
        let payload_end = payload_start + rdlen;
        if payload_end > msg.len() {
            return None;
        }
        if typ == TYPE_OPT {
            return Some(OptRecord { rdlen_pos, payload_start, payload_end });
        }
        off = payload_end;
    }
    None
}

/// 从 OPT 里取 option 65001（dnsmasq `add-mac`）并归一化成 MAC 字符串。
fn edns_mac(msg: &[u8]) -> Option<String> {
    let opt = find_opt(msg)?;
    let mut pos = opt.payload_start;
    while pos + 4 <= opt.payload_end {
        let code = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
        let len = u16::from_be_bytes([msg[pos + 2], msg[pos + 3]]) as usize;
        pos += 4;
        if pos + len > opt.payload_end {
            return None;
        }
        if code == EDNS_OPT_MAC {
            return decode_mac(&msg[pos..pos + len]);
        }
        pos += len;
    }
    None
}

/// dnsmasq 可能写 6 字节二进制、base64 文本或纯文本 MAC，三种都兼容。
fn decode_mac(b: &[u8]) -> Option<String> {
    if b.len() == 6 {
        let s = b
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect::<Vec<_>>()
            .join(":");
        return Some(s);
    }
    if b.is_empty() || b.len() > 64 {
        return None;
    }
    let text = String::from_utf8_lossy(b);
    let normalized = netsanitizer_engine::clientid::normalize_mac(&text);
    if !normalized.is_empty() {
        return Some(normalized);
    }
    // base64 形式：解码后仍是 6 字节才算有效。
    use base64::Engine as _;
    if let Ok(dec) = base64::engine::general_purpose::STANDARD.decode(text.trim()) {
        if dec.len() == 6 {
            return Some(
                dec.iter()
                    .map(|x| format!("{x:02x}"))
                    .collect::<Vec<_>>()
                    .join(":"),
            );
        }
    }
    None
}

/// 删除 OPT 里的 65001 选项（保留 DO 位和其它 EDNS 选项），并返回客户端标签。
///
/// 必须在转发上游前做：否则客户端 MAC 会被送到公共 DNS，属于隐私泄露。
/// 返回的第二项是 `host (ip)` 形式的客户端标签，供 DNS 安全观察归属使用。
fn prepare_request(req: &[u8], clients: Option<&netsanitizer_engine::clientid::Resolver>) -> (Vec<u8>, String) {
    let label = match (edns_mac(req), clients) {
        (Some(mac), Some(r)) => r.lookup(&mac),
        (Some(mac), None) => format!("mac:{mac}"),
        _ => "local".to_string(),
    };
    let Some(opt) = find_opt(req) else {
        return (req.to_vec(), label);
    };
    let payload = &req[opt.payload_start..opt.payload_end];
    let mut kept: Vec<u8> = Vec::with_capacity(payload.len());
    let mut changed = false;
    let mut pos = 0usize;
    while pos + 4 <= payload.len() {
        let code = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
        let len = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]) as usize;
        let start = pos;
        pos += 4;
        if pos + len > payload.len() {
            return (req.to_vec(), label);
        }
        if code == EDNS_OPT_MAC {
            changed = true;
            pos += len;
            continue;
        }
        kept.extend_from_slice(&payload[start..pos + len]);
        pos += len;
    }
    if !changed {
        return (req.to_vec(), label);
    }
    let mut out = Vec::with_capacity(req.len() - (payload.len() - kept.len()));
    out.extend_from_slice(&req[..opt.rdlen_pos]);
    out.extend_from_slice(&(kept.len() as u16).to_be_bytes());
    out.extend_from_slice(&kept);
    out.extend_from_slice(&req[opt.payload_end..]);
    (out, label)
}

fn skip_name(msg: &[u8], mut off: usize) -> Option<usize> {    loop {
        let c = *msg.get(off)?;
        if c == 0 {
            return Some(off + 1);
        }
        if c & 0xc0 == 0xc0 {
            return Some(off + 2);
        }
        if c & 0xc0 != 0 {
            return None;
        }
        off += 1 + c as usize;
        if off > msg.len() {
            return None;
        }
    }
}

/// 原地把 ech 与含 h3 的 alpn 参数键改成未知键，报文长度不变。
fn strip_svc_params(msg: &mut [u8]) -> bool {
    if msg.len() < 12 {
        return false;
    }
    let qd = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let total = u16::from_be_bytes([msg[6], msg[7]]) as usize
        + u16::from_be_bytes([msg[8], msg[9]]) as usize
        + u16::from_be_bytes([msg[10], msg[11]]) as usize;
    let mut off = 12usize;
    for _ in 0..qd {
        off = match skip_name(msg, off) {
            Some(v) => v,
            None => return false,
        };
        off += 4;
        if off > msg.len() {
            return false;
        }
    }
    let mut changed = false;
    for _ in 0..total {
        off = match skip_name(msg, off) {
            Some(v) => v,
            None => return false,
        };
        if off + 10 > msg.len() {
            return false;
        }
        let typ = u16::from_be_bytes([msg[off], msg[off + 1]]);
        let rdlen = u16::from_be_bytes([msg[off + 8], msg[off + 9]]) as usize;
        let rstart = off + 10;
        let rend = rstart + rdlen;
        if rend > msg.len() {
            return false;
        }
        if typ == TYPE_SVCB || typ == TYPE_HTTPS {
            if let Some(target_end) = skip_name(msg, rstart + 2) {
                if target_end <= rend {
                    let mut pos = target_end;
                    while pos + 4 <= rend {
                        let key = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
                        let len = u16::from_be_bytes([msg[pos + 2], msg[pos + 3]]) as usize;
                        let val_start = pos + 4;
                        let val_end = val_start + len;
                        if val_end > rend {
                            return false;
                        }
                        let drop = key == KEY_ECH
                            || (key == KEY_ALPN
                                && msg[val_start..val_end]
                                    .windows(2)
                                    .any(|w| w == b"h3"));
                        if drop {
                            msg[pos..pos + 2].copy_from_slice(&UNKNOWN_KEY.to_be_bytes());
                            changed = true;
                        }
                        pos = val_end;
                    }
                }
            }
        }
        off = rend;
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_question() {
        let msg = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03ads\x03com\x00\x00\x01\x00\x01";        let q = parse_question(msg).unwrap();
        assert_eq!(q.name, "ads.com");
        assert_eq!(q.qtype, 1);
        assert_eq!(q.qend, msg.len());
    }

    #[test]
    fn nxdomain_keeps_question() {
        let msg = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03ads\x03com\x00\x00\x01\x00\x01";        let out = nxdomain(msg, msg.len());
        assert_eq!(out[3] & 0x0f, 3);
        assert_eq!(out[4..6], [0, 1]);
        assert_eq!(out[6..12], [0; 6]);
    }
}

#[cfg(test)]
mod cache_tests {
    use super::*;
    use std::time::{Duration, Instant};

    // a.example A 1.2.3.4, TTL 60
    const RESP: &[u8] = b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\
\x03ads\x03com\x00\x00\x01\x00\x01\
\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x01\x02\x03\x04";

    #[test]
    fn cache_hit_rewrites_id_and_shrinks_ttl() {
        let mut cache = DnsCache::new(4);
        let key = ("ads.com".to_string(), 1u16);
        cache.put(key.clone(), RESP.to_vec(), 60);
        {
            let e = cache.map.get_mut(&key).expect("entry");
            e.stored = Instant::now() - Duration::from_secs(5);
        }
        let out = cache.get(&key, 0xabcd).expect("cache hit");
        let msg = Message::from_vec(&out).expect("parse");
        assert_eq!(msg.metadata.id, 0xabcd);
        assert_eq!(msg.answers[0].ttl, 55);
        assert_eq!(msg.answers.len(), 1);
    }

    #[test]
    fn expired_entry_is_dropped() {
        let mut cache = DnsCache::new(4);
        let key = ("ads.com".to_string(), 1u16);
        cache.put(key.clone(), RESP.to_vec(), 60);
        {
            let e = cache.map.get_mut(&key).expect("entry");
            e.stored = Instant::now() - Duration::from_secs(70);
        }
        assert!(cache.get(&key, 7).is_none());
        assert_eq!(cache.len(), 0);
    }

    #[test]
    fn cap_evicts_oldest() {
        let mut cache = DnsCache::new(2);
        cache.put(("a.com".into(), 1), RESP.to_vec(), 60);
        cache.put(("b.com".into(), 1), RESP.to_vec(), 60);
        cache.put(("c.com".into(), 1), RESP.to_vec(), 60);
        assert_eq!(cache.len(), 2);
        assert!(cache.map.get(&("a.com".to_string(), 1)).is_none());
    }
}
