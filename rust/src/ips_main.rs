//! IPS 侧车：公开 IP 情报 + 轻量行为检测 + nftables 执行。
//!
//! 设计约束：
//! - 不进入转发路径，逐包处理由 nftables 完成；
//! - 只读 `/proc/net/nf_conntrack` 的新连接事件，不引入 netlink 依赖；
//! - 默认 shadow；enforce 只对明确命中的 IP 写独立 nft table；
//! - 内网/网关/允许列表永不封禁。

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn opt(args: &[String], key: &str, def: &str) -> String {
    args.iter()
        .position(|a| a == key)
        .and_then(|i| args.get(i + 1).cloned())
        .unwrap_or_else(|| def.to_string())
}

fn unquote(s: &str) -> String {
    let s = s.trim();
    if (s.starts_with('\'') && s.ends_with('\'')) || (s.starts_with('"') && s.ends_with('"')) {
        s[1..s.len().saturating_sub(1)].to_string()
    } else {
        s.to_string()
    }
}

#[derive(Clone)]
struct Cfg {
    enabled: bool,
    mode: String,
    list_urls: Vec<String>,
    update_hours: u64,
    max_cidrs: usize,
    allow_cidrs: String,
    block_outbound: bool,
    // 公共情报源是否参与“出站阻断”。默认 false：公开名单描述的是“攻击源”，
    // 拿它去封锁访问目标会误伤正常站点，出站只保留行为封禁与显式 C2。
    list_block_outbound: bool,
    // 行为封禁是否同时封“访问该 IP”。默认 false：误判一个 IP 就会把
    // 访问该 IP 的全部连接掐断（表现就是“某网站突然打不开”）。
    ban_outbound: bool,
    // enforce 落表前的熔断阈值：元素数超限即拒绝下发，避免一次错误名单
    // 把整张转发路径打穿。
    max_nft_elements: usize,
    ban_ttl: u64,
    ban_ttl_max: u64,
    strike_window: u64,
    max_bans: usize,
    conn_rate: usize,
    syn_rate: usize,
    port_scan_ports: usize,
    shadow_urls: Vec<String>,
    baseline_enabled: bool,
    baseline_factor: f64,
    baseline_warmup: u32,
    baseline_enforce: bool,
    nft_table: String,
    status_path: PathBuf,
    log_path: PathBuf,
}

fn load_cfg(path: &Path) -> Cfg {
    let text = fs::read_to_string(path).unwrap_or_default();
    let mut map = HashMap::<String, String>::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("config ") {
            continue;
        }
        let Some(rest) = line.strip_prefix("option ") else { continue };
        let mut it = rest.splitn(2, char::is_whitespace);
        let Some(k) = it.next() else { continue };
        let v = it.next().unwrap_or("").trim();
        map.insert(k.to_string(), unquote(v));
    }
    let get = |k: &str, d: &str| map.get(k).cloned().unwrap_or_else(|| d.to_string());
    let geti = |k: &str, d: usize| get(k, &d.to_string()).parse().unwrap_or(d);
    let getb = |k: &str, d: bool| matches!(get(k, if d { "1" } else { "0" }).as_str(), "1" | "true" | "yes" | "on");
    Cfg {
        enabled: matches!(get("ips_enabled", "1").as_str(), "1" | "true" | "yes" | "on"),
        mode: get("ips_mode", "shadow"),
        list_urls: get("ips_list_urls", "")
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        update_hours: geti("ips_update_hours", 12) as u64,
        max_cidrs: geti("ips_max_list_cidrs", 200000),
        allow_cidrs: get("ips_allow_cidrs", ""),
        block_outbound: getb("ips_block_outbound", true),
        list_block_outbound: getb("ips_list_block_outbound", false),
        ban_outbound: getb("ips_ban_outbound", false),
        max_nft_elements: geti("ips_max_nft_elements", 60000),
        ban_ttl: geti("ips_ban_ttl", 600) as u64,
        ban_ttl_max: geti("ips_ban_ttl_max", 3600) as u64,
        strike_window: geti("ips_strike_window", 3600) as u64,
        max_bans: geti("ips_max_bans", 200),
        conn_rate: geti("ips_conn_rate", 300),
        syn_rate: geti("ips_syn_rate", 100),
        port_scan_ports: geti("ips_port_scan_ports", 40),
        shadow_urls: get("ips_shadow_list_urls", "")
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        baseline_enabled: getb("ips_baseline_enabled", true),
        baseline_factor: get("ips_baseline_factor", "4").parse().unwrap_or(4.0),
        baseline_warmup: geti("ips_baseline_warmup", 30) as u32,
        baseline_enforce: getb("ips_baseline_enforce", false),
        nft_table: get("ips_nft_table", "netsanitizer_ips"),
        status_path: PathBuf::from(get("ips_status", "/tmp/netsanitizer-ips/status.json")),
        log_path: PathBuf::from(get("ips_log", "/var/log/netsanitizer-ips.log")),
    }
}

fn log(cfg: &Cfg, msg: &str) {
    if let Some(dir) = cfg.log_path.parent() {
        let _ = fs::create_dir_all(dir);
    }
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&cfg.log_path)
    {
        let _ = writeln!(f, "{} [ips] {}", now_ms(), msg);
    }
}

#[derive(Default, Clone)]
struct PrefixSet {
    v4: HashMap<u8, HashSet<u32>>,
    v6: HashMap<u8, HashSet<u128>>,
}

impl PrefixSet {
    fn insert(&mut self, ip: IpAddr, bits: u8) {
        match ip {
            IpAddr::V4(v) => {
                let bits = bits.min(32);
                let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
                self.v4.entry(bits).or_default().insert(u32::from(v) & mask);
            }
            IpAddr::V6(v) => {
                let bits = bits.min(128);
                let mask = if bits == 0 { 0 } else { u128::MAX << (128 - bits) };
                self.v6.entry(bits).or_default().insert(u128::from(v) & mask);
            }
        }
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v) => {
                let n = u32::from(v);
                for (bits, set) in &self.v4 {
                    let mask = if *bits == 0 { 0 } else { u32::MAX << (32 - *bits) };
                    if set.contains(&(n & mask)) {
                        return true;
                    }
                }
                false
            }
            IpAddr::V6(v) => {
                let n = u128::from(v);
                for (bits, set) in &self.v6 {
                    let mask = if *bits == 0 { 0 } else { u128::MAX << (128 - *bits) };
                    if set.contains(&(n & mask)) {
                        return true;
                    }
                }
                false
            }
        }
    }

    fn is_empty(&self) -> bool { self.v4.values().all(|x| x.is_empty()) && self.v6.values().all(|x| x.is_empty()) }
    fn len(&self) -> usize {
        self.v4.values().map(|v| v.len()).sum::<usize>()
            + self.v6.values().map(|v| v.len()).sum::<usize>()
    }

    // nftables 的 interval 集合不允许出现重叠区间。公开名单里经常同时有
    // /24 和它内部的 /32，直接逐条 add 会在中途报 conflicting intervals。
    // 输出前只保留最宽的父前缀，子前缀由 interval 集合天然覆盖。
    fn v4_covered(&self, bits: u8, n: u32) -> bool {
        self.v4.iter().any(|(b, set)| {
            *b < bits && set.contains(&(n & if *b == 0 { 0 } else { u32::MAX << (32 - *b) }))
        })
    }

    fn v6_covered(&self, bits: u8, n: u128) -> bool {
        self.v6.iter().any(|(b, set)| {
            *b < bits && set.contains(&(n & if *b == 0 { 0 } else { u128::MAX << (128 - *b) }))
        })
    }
}

fn parse_cidr(raw: &str) -> Option<(IpAddr, u8)> {
    let s = raw.trim().trim_matches(|c| c == '"' || c == '\'');
    if s.is_empty() || s.starts_with('#') || s.starts_with("//") || s.starts_with(';') {
        return None;
    }
    let token = s.split_whitespace().next()?;
    let (ip_s, bits_s) = token.split_once('/').unwrap_or((token, ""));
    let ip: IpAddr = ip_s.parse().ok()?;
    let bits = if bits_s.is_empty() {
        if ip.is_ipv4() { 32 } else { 128 }
    } else {
        bits_s.parse().ok()?
    };
    Some((ip, bits))
}

fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            v.is_loopback()
                || o[0] == 10
                || (o[0] == 172 && (16..=31).contains(&o[1]))
                || (o[0] == 192 && o[1] == 168)
                || (o[0] == 169 && o[1] == 254)
                || o[0] == 0
                || o[0] == 255
                || (o[0] == 100 && (64..=127).contains(&o[1]))
                // 组播 224.0.0.0/4 与保留/广播 240.0.0.0/4（含 255.255.255.255）
                // 绝不能被当成“公网恶意 IP”封禁：否则 DHCP 广播会被丢弃，全 LAN 拿不到租约。
                || o[0] >= 224
        }
        IpAddr::V6(v) => {
            let n = u128::from(v);
            v.is_loopback()
                || v.is_unspecified()
                || (n >> 121) == 0b1111110       // fc00::/7
                || (n >> 118) == 0b1111111010    // fe80::/10
                || (n >> 120) == 0xff            // ff00::/8 组播
        }
    }
}

// 前缀整段是否落进 IPv4 保留/组播/广播区间。
// 只检查首地址不够：像 224.0.0.0/3 这种前缀，首地址是组播起点，
// 但它的区间一路盖到 255.255.255.255，会把 DHCP 广播一并封掉。
fn v4_prefix_reserved(ip: Ipv4Addr, bits: u8) -> bool {
    let bits = bits.min(32);
    let mask: u32 = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
    let start = u32::from(ip) & mask;
    let end = start | !mask;
    const RANGES: [(u32, u32); 5] = [
        (0x0000_0000, 0x00FF_FFFF), // 0.0.0.0/8
        (0x7F00_0000, 0x7FFF_FFFF), // 127.0.0.0/8
        (0xA9FE_0000, 0xA9FE_FFFF), // 169.254.0.0/16
        (0xE000_0000, 0xEFFF_FFFF), // 224.0.0.0/4
        (0xF000_0000, 0xFFFF_FFFF), // 240.0.0.0/4（含 255.255.255.255）
    ];
    RANGES.iter().any(|(lo, hi)| start <= *hi && end >= *lo)
}

fn v6_prefix_reserved(ip: Ipv6Addr, bits: u8) -> bool {
    let bits = bits.min(128);
    let mask: u128 = if bits == 0 { 0 } else { u128::MAX << (128 - bits) };
    let start = u128::from(ip) & mask;
    let end = start | !mask;
    const RANGES: [(u128, u128); 3] = [
        (0xfc00_u128 << 112, (0xfdff_u128 << 112) | ((1u128 << 112) - 1)), // fc00::/7
        (0xfe80_u128 << 112, (0xfebf_u128 << 112) | ((1u128 << 112) - 1)), // fe80::/10
        (0xff00_u128 << 112, u128::MAX),                                   // ff00::/8
    ];
    RANGES.iter().any(|(lo, hi)| start <= *hi && end >= *lo)
}

fn prefix_blockable(ip: IpAddr, bits: u8) -> bool {
    if is_private(ip) {
        return false;
    }
    match ip {
        IpAddr::V4(v) => !v4_prefix_reserved(v, bits),
        IpAddr::V6(v) => !v6_prefix_reserved(v, bits),
    }
}

// 情报源里经常混入 /8、/12、/16 这种超大网段（例如把整段运营商地址
// 标成 fullbogon）。入站全量拦截仍可能误伤正常访问，先要求前缀至少到
// /16（IPv6 /32）；出站只使用 /24（IPv6 /64）及更精确的前缀。
const MIN_INBOUND_V4_BITS: u8 = 16;
const MIN_INBOUND_V6_BITS: u8 = 32;
const MIN_OUTBOUND_V4_BITS: u8 = 24;
const MIN_OUTBOUND_V6_BITS: u8 = 64;

fn min_inbound_bits(ip: IpAddr) -> u8 {
    match ip {
        IpAddr::V4(_) => MIN_INBOUND_V4_BITS,
        IpAddr::V6(_) => MIN_INBOUND_V6_BITS,
    }
}

fn outbound_eligible(ip: IpAddr, bits: u8) -> bool {
    match ip {
        IpAddr::V4(_) => bits >= MIN_OUTBOUND_V4_BITS,
        IpAddr::V6(_) => bits >= MIN_OUTBOUND_V6_BITS,
    }
}

fn load_allow(cfg: &Cfg) -> PrefixSet {
    let mut set = PrefixSet::default();
    for raw in cfg.allow_cidrs.split(',') {
        if let Some((ip, bits)) = parse_cidr(raw) {
            set.insert(ip, bits);
        }
    }
    set
}

// 本机/内网地址集合：用于判定一条 conntrack 记录到底是“别人连进来”（入站）
// 还是“内网设备连出去”（出站）。只按源地址是否私网判断是不够的：
// IPv6 前缀扩展后内网设备出站时源地址是公网 240e::，会被误当成公网扫描源。
#[derive(Default, Clone)]
struct LocalNets {
    v4: Vec<(u32, u8)>,
    v6: Vec<(u128, u8)>,
}

impl LocalNets {
    fn empty(&self) -> bool { self.v4.is_empty() && self.v6.is_empty() }

    fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v) => {
                let n = u32::from(v);
                self.v4.iter().any(|(net, bits)| {
                    let mask = if *bits == 0 { 0 } else { u32::MAX << (32 - *bits) };
                    (n & mask) == *net
                })
            }
            IpAddr::V6(v) => {
                let n = u128::from(v);
                self.v6.iter().any(|(net, bits)| {
                    let mask = if *bits == 0 { 0 } else { u128::MAX << (128 - *bits) };
                    (n & mask) == *net
                })
            }
        }
    }
}

fn local_networks() -> LocalNets {
    let mut out = LocalNets::default();
    let Ok(txt) = Command::new("ip").args(["-o", "addr", "show"]).output() else { return out };
    let text = String::from_utf8_lossy(&txt.stdout);
    for line in text.lines() {
        // 形如： 2: br-lan    inet 192.168.100.1/24 brd ...
        let Some(pos) = line.find(" inet ") else { continue };
        let rest = &line[pos + 6..];
        let Some(tok) = rest.split_whitespace().next() else { continue };
        let Some((ip_s, bits_s)) = tok.split_once('/') else { continue };
        let Ok(ip) = ip_s.parse::<IpAddr>() else { continue };
        let Ok(bits) = bits_s.parse::<u8>() else { continue };
        match ip {
            IpAddr::V4(v) => {
                let bits = bits.min(32);
                let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
                out.v4.push((u32::from(v) & mask, bits));
            }
            IpAddr::V6(v) => {
                let bits = bits.min(128);
                let mask = if bits == 0 { 0 } else { u128::MAX << (128 - bits) };
                out.v6.push((u128::from(v) & mask, bits));
            }
        }
    }
    out.v4.sort_by_key(|(_, b)| *b);
    out
}

// mirror_urls 为公共镜像返回同一份资源的备用地址。
// cdn.jsdelivr.net 在本链路上长期被重置，只靠 "keeping cached file" 兜底
// 会让名单越放越旧；fastly/gcore 节点可用，作为透明回退。
fn mirror_urls(url: &str) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(rest) = url.strip_prefix("https://cdn.jsdelivr.net/") {
        for host in ["fastly.jsdelivr.net", "gcore.jsdelivr.net", "testingcf.jsdelivr.net"] {
            out.push(format!("https://{host}/{rest}"));
        }
    } else if let Some(rest) = url.strip_prefix("https://raw.githubusercontent.com/") {
        // raw 与 jsdelivr 的 gh 通道同构：<owner>/<repo>/<branch>/<path>
        let parts: Vec<&str> = rest.splitn(4, '/').collect();
        if parts.len() == 4 {
            let gh = format!("gh/{}/{}@{}/{}", parts[0], parts[1], parts[2], parts[3]);
            for host in ["fastly.jsdelivr.net", "gcore.jsdelivr.net"] {
                out.push(format!("https://{host}/{gh}"));
            }
        }
    }
    out
}

fn download(url: &str, out: &Path) -> Result<(), String> {
    let mut errs: Vec<String> = Vec::new();
    match download_one(url, out) {
        Ok(()) => return Ok(()),
        Err(e) => errs.push(e),
    }
    for m in mirror_urls(url) {
        match download_one(&m, out) {
            Ok(()) => return Ok(()),
            Err(e) => errs.push(e),
        }
    }
    Err(errs.join(" | "))
}

fn download_one(url: &str, out: &Path) -> Result<(), String> {
    let tmp = out.with_extension("part");
    let _ = fs::remove_file(&tmp);
    let attempts: [(&str, Vec<&str>); 3] = [
        ("curl", vec!["-fsSL", "--max-time", "180", "-A", "NetSanitizer-IPS/1.0", "-o", tmp.to_str().unwrap_or("/tmp/ips.part"), url]),
        ("uclient-fetch", vec!["-q", "-T", "180", "-O", tmp.to_str().unwrap_or("/tmp/ips.part"), url]),
        ("wget", vec!["-q", "-T", "180", "-O", tmp.to_str().unwrap_or("/tmp/ips.part"), url]),
    ];
    for (bin, args) in attempts {
        let status = Command::new(bin).args(args).status();
        if let Ok(st) = status {
            if st.success() && tmp.metadata().map(|m| m.len() > 0).unwrap_or(false) {
                fs::rename(&tmp, out).map_err(|e| e.to_string())?;
                return Ok(());
            }
        }
        let _ = fs::remove_file(&tmp);
    }
    Err(format!("download failed: {url}"))
}

fn load_lists(cfg: &Cfg, allow: &PrefixSet) -> (PrefixSet, usize, Vec<String>, bool) {
    let mut set = PrefixSet::default();
    let mut count = 0usize;
    let mut skipped = 0usize;
    let mut errors = Vec::new();
    let mut updated = false;
    let cache = PathBuf::from("/tmp/netsanitizer-ips/lists");
    let _ = fs::create_dir_all(&cache);
    for (i, url) in cfg.list_urls.iter().enumerate() {
        let file = cache.join(format!("source-{i}.txt"));
        let ok = download(url, &file);
        if let Err(e) = ok {
            // 下载失败时保留上一次的本地文件；没有旧文件才报错。
            if !file.exists() {
                errors.push(e);
                continue;
            }
            errors.push(format!("{e}; keeping cached file"));
        } else {
            updated = true;
        }
        let text = match fs::read_to_string(&file) {
            Ok(t) => t,
            Err(e) => {
                errors.push(format!("read {}: {e}", file.display()));
                continue;
            }
        };
        for raw in text.lines() {
            if count >= cfg.max_cidrs {
                errors.push("max list cidrs reached; truncated".into());
                break;
            }
            if let Some((ip, bits)) = parse_cidr(raw) {
                if bits < min_inbound_bits(ip) {
                    skipped += 1;
                    continue;
                }
                if !prefix_blockable(ip, bits) || allow.contains(ip) {
                    continue;
                }
                set.insert(ip, bits);
                count += 1;
            }
        }
    }
    if skipped > 0 {
        log(cfg, &format!("skipped broad prefixes={skipped} (v4<{MIN_INBOUND_V4_BITS} / v6<{MIN_INBOUND_V6_BITS})"));
    }
    (set, count, errors, updated)
}

fn load_shadow(cfg: &Cfg, allow: &PrefixSet) -> (PrefixSet, usize, Vec<String>) {
    let mut set = PrefixSet::default();
    let mut count = 0usize;
    let mut skipped = 0usize;
    let mut errors = Vec::new();
    if cfg.shadow_urls.is_empty() {
        return (set, 0, errors);
    }
    let cache = PathBuf::from("/tmp/netsanitizer-ips/lists");
    let _ = fs::create_dir_all(&cache);
    for (i, url) in cfg.shadow_urls.iter().enumerate() {
        let file = cache.join(format!("shadow-{i}.txt"));
        if let Err(e) = download(url, &file) {
            if !file.exists() {
                errors.push(format!("shadow {e}"));
                continue;
            }
            errors.push(format!("shadow {e}; keeping cached file"));
        }
        let text = match fs::read_to_string(&file) {
            Ok(t) => t,
            Err(e) => {
                errors.push(format!("shadow read {}: {e}", file.display()));
                continue;
            }
        };
        for raw in text.lines() {
            if count >= cfg.max_cidrs {
                errors.push("shadow max cidrs reached; truncated".into());
                break;
            }
            if let Some((ip, bits)) = parse_cidr(raw) {
                if bits < min_inbound_bits(ip) {
                    skipped += 1;
                    continue;
                }
                if !prefix_blockable(ip, bits) || allow.contains(ip) {
                    continue;
                }
                set.insert(ip, bits);
                count += 1;
            }
        }
    }
    if skipped > 0 {
        log(cfg, &format!("shadow skipped broad prefixes={skipped}"));
    }
    (set, count, errors)
}

fn nft_apply_table(cfg: &Cfg, block: &PrefixSet) -> Result<(usize, usize), String> {
    let table = if cfg.nft_table
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        cfg.nft_table.as_str()
    } else {
        "netsanitizer_ips"
    };
    // 出站只接受精确前缀：FireHOL/Spamhaus 里常出现 /12、/16 的整段
    // 运营商地址，直接用于 daddr drop 会误伤大量正常站点。入站仍保留
    // 这些较宽前缀，因为它们描述的是“来自该网段的攻击源”。
    // 公共情报默认不参与出站阻断（ips_list_block_outbound=0）：公开名单
    // 描述的是“谁在攻击”，不是“你不该访问谁”，用它做 daddr 拦截必然误伤。
    let mut out = PrefixSet::default();
    if cfg.list_block_outbound {
        for (bits, nets) in &block.v4 {
            for n in nets {
                let ip = IpAddr::V4(Ipv4Addr::from(*n));
                if !outbound_eligible(ip, *bits) || out.v4_covered(*bits, *n) {
                    continue;
                }
                out.insert(ip, *bits);
            }
        }
        for (bits, nets) in &block.v6 {
            for n in nets {
                let ip = IpAddr::V6(Ipv6Addr::from(*n));
                if !outbound_eligible(ip, *bits) || out.v6_covered(*bits, *n) {
                    continue;
                }
                out.insert(ip, *bits);
            }
        }
    }
    // 熔断：名单规模异常时拒绝下发，宁可继续跑 shadow 也不要把转发打穿。
    let guard = cfg.max_nft_elements.max(1000);
    if block.len() > guard {
        return Err(format!("refuse enforce: elements={} > guard={}", block.len(), guard));
    }
    let mut s = String::new();
    s.push_str(&format!("add table inet {table}\n"));
    s.push_str(&format!("delete table inet {table}\n"));
    s.push_str(&format!("table inet {table} {{\n"));
    s.push_str("  set block_v4 { type ipv4_addr; flags interval; }\n");
    s.push_str("  set block_v6 { type ipv6_addr; flags interval; }\n");
    s.push_str("  set out_v4 { type ipv4_addr; flags interval; }\n");
    s.push_str("  set out_v6 { type ipv6_addr; flags interval; }\n");
    s.push_str("  chain prerouting {\n");
    s.push_str("    type filter hook prerouting priority -150; policy accept;\n");
    // 兜底护栏：即使名单里混进了保留段，也不允许影响 DHCP/组播/广播。
    s.push_str("    udp dport { 67, 68 } accept\n");
    s.push_str("    ip daddr 224.0.0.0/3 accept\n");
    s.push_str("    ip6 daddr { fc00::/7, fe80::/10, ff00::/8 } accept\n");
    // 只拦新连接：名单刷新的瞬间不能把已经在跑的会话（下载/直播/长连接）掐断。
    s.push_str("    ip saddr @block_v4 ct state new drop\n");
    s.push_str("    ip6 saddr @block_v6 ct state new drop\n");
    if cfg.block_outbound && cfg.list_block_outbound {
        s.push_str("    ip daddr @out_v4 ct state new drop\n");
        s.push_str("    ip6 daddr @out_v6 ct state new drop\n");
    }
    s.push_str("  }\n");
    s.push_str("}\n");
    let mut emitted = 0usize;
    for (bits, nets) in &block.v4 {
        for n in nets {
            if block.v4_covered(*bits, *n) {
                continue;
            }
            let ip = Ipv4Addr::from(*n);
            s.push_str(&format!(
                "add element inet {table} block_v4 {{ {}/{} }}\n",
                ip, bits
            ));
            emitted += 1;
        }
    }
    for (bits, nets) in &block.v6 {
        for n in nets {
            if block.v6_covered(*bits, *n) {
                continue;
            }
            let ip = Ipv6Addr::from(*n);
            s.push_str(&format!(
                "add element inet {table} block_v6 {{ {}/{} }}\n",
                ip, bits
            ));
            emitted += 1;
        }
    }
    let mut out_emitted = 0usize;
    for (bits, nets) in &out.v4 {
        for n in nets {
            if out.v4_covered(*bits, *n) {
                continue;
            }
            let ip = Ipv4Addr::from(*n);
            s.push_str(&format!(
                "add element inet {table} out_v4 {{ {}/{} }}\n",
                ip, bits
            ));
            out_emitted += 1;
        }
    }
    for (bits, nets) in &out.v6 {
        for n in nets {
            if out.v6_covered(*bits, *n) {
                continue;
            }
            let ip = Ipv6Addr::from(*n);
            s.push_str(&format!(
                "add element inet {table} out_v6 {{ {}/{} }}\n",
                ip, bits
            ));
            out_emitted += 1;
        }
    }
    let path = PathBuf::from("/tmp/netsanitizer-ips/nft.batch");
    if let Some(dir) = path.parent() {
        let _ = fs::create_dir_all(dir);
    }
    fs::write(&path, s).map_err(|e| e.to_string())?;
    let st = Command::new("nft").args(["-f", path.to_str().unwrap_or("/tmp/netsanitizer-ips/nft.batch")]).status();
    match st {
        Ok(st) if st.success() => Ok((emitted, out_emitted)),
        Ok(st) => Err(format!("nft exited {st}")),
        Err(e) => Err(format!("nft unavailable: {e}")),
    }
}

fn table_name(cfg: &Cfg) -> &str {
    if cfg.nft_table.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        cfg.nft_table.as_str()
    } else {
        "netsanitizer_ips"
    }
}

// 行为封禁单独一张表：情报名单每 update_hours 会整表重建（add table + delete table），
// 如果 ban 集合和名单放在同一张表里，每次刷新都会把已生效的封禁全部清空，
// 而内存里还记得这些封禁，于是出现“页面显示封禁中、实际已经不生效”的假象。
fn ban_table_name(cfg: &Cfg) -> String {
    format!("{}_ban", table_name(cfg))
}

fn nft_apply_ban_table(cfg: &Cfg) -> Result<(), String> {
    let t = ban_table_name(cfg);
    let mut s = String::new();
    s.push_str(&format!("add table inet {t}\n"));
    s.push_str(&format!("delete table inet {t}\n"));
    s.push_str(&format!("table inet {t} {{\n"));
    s.push_str(&format!("  set ban_v4 {{ type ipv4_addr; flags timeout; timeout {}s; }}\n", cfg.ban_ttl));
    s.push_str(&format!("  set ban_v6 {{ type ipv6_addr; flags timeout; timeout {}s; }}\n", cfg.ban_ttl));
    s.push_str("  chain prerouting {\n");
    // 比名单表更早进入钩子：先处理行为封禁，再看情报名单。
    s.push_str("    type filter hook prerouting priority -160; policy accept;\n");
    s.push_str("    udp dport { 67, 68 } accept\n");
    s.push_str("    ip saddr @ban_v4 ct state new drop\n");
    s.push_str("    ip6 saddr @ban_v6 ct state new drop\n");
    // 出站封禁默认关闭：一个误判 IP 会连带把访问它的连接全部掐断，
    // 表现就是“某个网站突然打不开”，排查成本极高。
    if cfg.ban_outbound {
        s.push_str("    ip daddr @ban_v4 ct state new drop\n");
        s.push_str("    ip6 daddr @ban_v6 ct state new drop\n");
    }
    s.push_str("  }\n");
    s.push_str("}\n");
    let path = PathBuf::from("/tmp/netsanitizer-ips/ban_table.batch");
    if let Some(dir) = path.parent() {
        let _ = fs::create_dir_all(dir);
    }
    fs::write(&path, s).map_err(|e| e.to_string())?;
    match Command::new("nft").args(["-f", path.to_str().unwrap_or("/tmp/netsanitizer-ips/ban_table.batch")]).status() {
        Ok(st) if st.success() => Ok(()),
        Ok(st) => Err(format!("nft exited {st}")),
        Err(e) => Err(format!("nft unavailable: {e}")),
    }
}

fn nft_ban(cfg: &Cfg, ip: IpAddr, ttl: u64) -> Result<(), String> {
    let table = ban_table_name(cfg);
    let table = table.as_str();
    let (set, addr) = match ip {
        IpAddr::V4(v) => ("ban_v4", v.to_string()),
        IpAddr::V6(v) => ("ban_v6", v.to_string()),
    };
    let element = format!("{addr} timeout {ttl}s");
    let path = PathBuf::from("/tmp/netsanitizer-ips/ban.batch");
    let body = format!("add element inet {table} {set} {{ {element} }}\n");
    fs::write(&path, body).map_err(|e| e.to_string())?;
    match Command::new("nft").args(["-f", path.to_str().unwrap_or("/tmp/netsanitizer-ips/ban.batch")]).status() {
        Ok(st) if st.success() => Ok(()),
        Ok(st) => Err(format!("nft ban exited {st}")),
        Err(e) => Err(format!("nft ban unavailable: {e}")),
    }
}

#[derive(Default)]
struct SrcWindow {
    events: VecDeque<(Instant, bool)>,
    ports: HashMap<u16, Instant>,
}

impl SrcWindow {
    fn push(&mut self, syn: bool, dport: u16, now: Instant) {
        self.events.push_back((now, syn));
        self.ports.insert(dport, now);
        self.trim(now);
    }

    fn trim(&mut self, now: Instant) {
        while self.events.front().map(|(t, _)| now.duration_since(*t).as_secs() > 60).unwrap_or(false) {
            self.events.pop_front();
        }
        self.ports.retain(|_, t| now.duration_since(*t).as_secs() <= 60);
    }

    fn conn(&self) -> usize { self.events.len() }
    fn syn(&self) -> usize { self.events.iter().filter(|(_, s)| *s).count() }
    fn ports(&self) -> usize { self.ports.len() }
}

// conntrack 行结构：`ipv4 2 tcp 6 431999 ESTABLISHED src=A dst=B sport=.. dport=..
// src=C dst=D sport=.. dport=.. mark=..`，其中后一组是回程元组。
// 这里只取第一组（连接发起方向），并且把第 3 个字段（协议名）放进 key：
// 之前 key 里 proto 恒为空，同端口的 TCP/UDP 会互相吃掉，造成漏报。
fn parse_conntrack(line: &str) -> Option<(String, IpAddr, IpAddr, u16, bool, bool)> {
    let mut src = None;
    let mut dst = None;
    let mut sport = 0u16;
    let mut dport = 0u16;
    let mut proto = "";
    let mut seen_endpoint = false;
    let mut syn = false;
    for (idx, part) in line.split_whitespace().enumerate() {
        if idx == 2 && proto.is_empty() {
            proto = part;
        }
        if let Some(v) = part.strip_prefix("src=") {
            if !seen_endpoint {
                src = v.parse::<IpAddr>().ok();
                seen_endpoint = true;
            }
        } else if let Some(v) = part.strip_prefix("dst=") {
            if dst.is_none() {
                dst = v.parse::<IpAddr>().ok();
            }
        } else if let Some(v) = part.strip_prefix("sport=") {
            if sport == 0 {
                sport = v.parse().unwrap_or(0);
            }
        } else if let Some(v) = part.strip_prefix("dport=") {
            if dport == 0 {
                dport = v.parse().unwrap_or(0);
            }
        } else if let Some(v) = part.strip_prefix("state=") {
            syn = v == "SYN_SENT" || v == "SYN_RECV" || v == "NEW";
        }
    }
    let s = src?;
    let d = dst?;
    // [UNREPLIED] 表示对端只发了包、没有任何回包：扫描/探测的强特征。
    // 正常服务的入站连接在 2 秒轮询内基本都已收到 SYN-ACK，不会长期停留。
    let unreplied = line.contains("[UNREPLIED]");
    // 只按五元组建索引，忽略 packets/bytes 等会随轮询变化的计数字段，
    // 否则每次读取都会把同一条连接误判成新连接。
    let key = format!("{}:{}>{}:{}/{}", s, sport, d, dport, proto);
    Some((key, s, d, dport, syn, unreplied))
}

fn write_status(cfg: &Cfg, st: &Status) {
    if let Some(dir) = cfg.status_path.parent() {
        let _ = fs::create_dir_all(dir);
    }
    let tmp = cfg.status_path.with_extension("tmp");
    if let Ok(mut f) = fs::File::create(&tmp) {
        if f.write_all(st.to_json().as_bytes()).is_ok() {
            let _ = fs::rename(&tmp, &cfg.status_path);
        }
    }
}

struct Status {
    mode: String,
    enabled: bool,
    lists: usize,
    bans: usize,
    triggers: u64,
    blocked_hits: u64,
    events: u64,
    nft_ready: bool,
    nft_elements: usize,
    nft_out_elements: usize,
    last: String,
    errors: Vec<String>,
    updated: u64,
    conntrack: bool,
    shadow_feed_match: u64,
    baseline_would_ban: u64,
}

impl Status {
    fn to_json(&self) -> String {
        let errs = self.errors.iter().map(|e| format!("\"{}\"", e.replace('"', "\\\""))).collect::<Vec<_>>().join(",");
        format!(
            "{{\"running\":true,\"enabled\":{},\"mode\":\"{}\",\"lists\":{},\"nft_elements\":{},\"nft_out_elements\":{},\"bans\":{},\"triggers\":{},\"blocked_hits\":{},\"events\":{},\"nft_ready\":{},\"conntrack\":{},\"shadow_feed_match\":{},\"baseline_would_ban\":{},\"last\":\"{}\",\"errors\":[{}],\"updated\":{}}}",
            self.enabled, self.mode, self.lists, self.nft_elements, self.nft_out_elements, self.bans, self.triggers, self.blocked_hits, self.events,
            self.nft_ready, self.conntrack, self.shadow_feed_match, self.baseline_would_ban,
            self.last.replace('"', "\\\""), errs, self.updated
        )
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cfg_path = PathBuf::from(opt(&args, "--config", "/etc/config/netsanitizer"));
    let once = args.iter().any(|a| a == "--once");
    let cfg = load_cfg(&cfg_path);
    let _ = fs::create_dir_all("/tmp/netsanitizer-ips");
    log(&cfg, &format!("start mode={} enabled={}", cfg.mode, cfg.enabled));
    let allow = load_allow(&cfg);
    // 先落状态再加载名单：公开名单源在境内可能很慢，不能阻塞行为检测和
    // LuCI 状态显示。名单在后台线程加载，加载完成后再替换内存集。
    let boot = Status {
        mode: cfg.mode.clone(),
        enabled: cfg.enabled,
        lists: 0,
        bans: 0,
        triggers: 0,
        blocked_hits: 0,
        events: 0,
        nft_ready: false,
        nft_elements: 0,
        nft_out_elements: 0,
        last: "lists loading".into(),
        errors: Vec::new(),
        updated: now_ms(),
        conntrack: false,
        shadow_feed_match: 0,
        baseline_would_ban: 0,
    };
    write_status(&cfg, &boot);
    if once {
        let (block, _n, mut errors, updated) = load_lists(&cfg, &allow);
        let mut nft_ready = false;
        let mut nft_elements = 0;
        let mut nft_out_elements = 0;
        if cfg.mode == "enforce" && cfg.enabled {
            match nft_apply_table(&cfg, &block) {
                Ok((n, out_n)) => {
                    nft_ready = true;
                    nft_elements = n;
                    nft_out_elements = out_n;
                }
                Err(e) => {
                    errors.push(format!("nft apply failed: {e}"));
                    log(&cfg, &format!("nft apply failed: {e}"));
                }
            }
        }
        let mut st = boot;
        st.lists = block.len();
        st.nft_elements = nft_elements;
        st.nft_out_elements = nft_out_elements;
        st.errors = errors;
        st.nft_ready = nft_ready;
        st.last = if updated { "lists updated".into() } else { "cached lists".into() };
        write_status(&cfg, &st);
        return;
    }

    let block_shared = Arc::new(RwLock::new(PrefixSet::default()));
    let errs_shared = Arc::new(Mutex::new(Vec::<String>::new()));
    let nft_ready_shared = Arc::new(AtomicBool::new(false));
    let nft_elems_shared = Arc::new(AtomicUsize::new(0));
    let nft_out_elems_shared = Arc::new(AtomicUsize::new(0));
    let banned = Arc::new(Mutex::new(HashMap::<IpAddr, Instant>::new()));
    // 影子名单：只做匹配统计，不写 nft。用于评估新情报源误报率。
    let shadow_shared = Arc::new(RwLock::new(PrefixSet::default()));
    let shadow_hits_shared = Arc::new(AtomicUsize::new(0));
    // 重复 offender 的升级封禁窗口：同一 IP 在窗口内二次触发时 TTL 翻倍。
    let mut strikes: HashMap<IpAddr, (Instant, u32)> = HashMap::new();
    let mut shadow_last_log: HashMap<IpAddr, Instant> = HashMap::new();
    let cfg_arc = Arc::new(cfg.clone());
    let banned2 = banned.clone();
    let shadow_u0 = shadow_shared.clone();
    // 行为封禁表与情报名单表解耦后，名单刷新不会再清空封禁。
    let ban_ready_shared = Arc::new(AtomicBool::new(false));
    if cfg_arc.mode == "enforce" && cfg_arc.enabled {
        match nft_apply_ban_table(&cfg_arc) {
            Ok(_) => {
                ban_ready_shared.store(true, Ordering::Relaxed);
                log(&cfg_arc, &format!("ban table {} ready", ban_table_name(&cfg_arc)));
            }
            Err(e) => {
                log(&cfg_arc, &format!("ban table create failed: {e}"));
                errs_shared.lock().unwrap().push(format!("ban table failed: {e}"));
            }
        }
    }
    // 名单加载/更新线程：启动即加载，之后按 update_hours 周期刷新。
    {
        let cfg_u = cfg_arc.clone();
        let allow_u = allow.clone();
        let block_u = block_shared.clone();
        let errs_u = errs_shared.clone();
        let nft_u = nft_ready_shared.clone();
        let nft_n_u = nft_elems_shared.clone();
        let nft_out_u = nft_out_elems_shared.clone();
        let shadow_u = shadow_u0.clone();
        thread::spawn(move || {
            let mut last: Option<Instant> = None;
            loop {
                if let Some(t) = last {
                    if t.elapsed() < Duration::from_secs(cfg_u.update_hours.saturating_mul(3600)) {
                        thread::sleep(Duration::from_secs(60));
                        continue;
                    }
                }
                let (new_block, _n, errs, updated) = load_lists(&cfg_u, &allow_u);
                if updated || !new_block.is_empty() {
                    if cfg_u.mode == "enforce" && cfg_u.enabled {
                        match nft_apply_table(&cfg_u, &new_block) {
                            Ok((n, out_n)) => {
                                nft_u.store(true, Ordering::Relaxed);
                                nft_n_u.store(n, Ordering::Relaxed);
                                nft_out_u.store(out_n, Ordering::Relaxed);
                                // 这一轮已经成功落表，历史“落表失败”的记录必须清掉，
                                // 否则 LuCI 会一直显示早就恢复的错误。
                                errs_u.lock().unwrap().retain(|x| !x.starts_with("nft apply failed"));
                                log(&cfg_u, &format!("nft table {} applied, elements={} out={} raw={}", cfg_u.nft_table, n, out_n, new_block.len()));
                            }
                            Err(e) => {
                                log(&cfg_u, &format!("nft apply failed: {e}"));
                                errs_u.lock().unwrap().push(format!("nft apply failed: {e}"));
                            }
                        }
                    }
                    log(&cfg_u, &format!("lists loaded cidrs={} updated={updated}", new_block.len()));
                    *block_u.write().unwrap() = new_block;
                }
                // 追加而不是覆盖：下载/落表失败的记录不能被下一轮空错误冲掉，
                // 否则 LuCI 上永远看不到“为什么没生效”。
                {
                    let mut e = errs_u.lock().unwrap();
                    for x in errs {
                        if !e.contains(&x) {
                            e.push(x);
                        }
                    }
                    if e.len() > 16 {
                        let drop_n = e.len() - 16;
                        e.drain(0..drop_n);
                    }
                }
                if !cfg_u.shadow_urls.is_empty() {
                    let (sh, n_sh, sh_errs) = load_shadow(&cfg_u, &allow_u);
                    log(&cfg_u, &format!("shadow lists cidrs={n_sh}"));
                    for e in sh_errs {
                        log(&cfg_u, &format!("shadow: {e}"));
                    }
                    *shadow_u.write().unwrap() = sh;
                }
                last = Some(Instant::now());
                thread::sleep(Duration::from_secs(60));
            }
        });
    }

    let mut prev: HashSet<String> = HashSet::new();
    let mut windows: HashMap<IpAddr, SrcWindow> = HashMap::new();
    // baseline 连续命中计数：单次 2 秒采样出现高连接不等于扫描。
    // 只有连续 3 个采样窗口都越过绝对门槛才进入封禁。
    let mut baseline_hits: HashMap<IpAddr, u32> = HashMap::new();
    // EWMA 连接数基线：用于识别明显偏离自身常态的源（本机 CDN 突发不拦）。
    let mut baseline_ewma: HashMap<IpAddr, f64> = HashMap::new();
    let mut baseline_samp: HashMap<IpAddr, u32> = HashMap::new();
    // 本机/内网前缀，用于区分“入站新连接”和“内网设备出站”。
    let mut local = local_networks();
    let mut local_tick = 0u32;
    let mut st = boot;
    loop {
        if !cfg_arc.enabled {
            thread::sleep(Duration::from_secs(5));
            continue;
        }
        // 每 60 轮（约 2 分钟）刷新一次本机前缀：DHCP/前缀变更后方向判定要跟着走，
        // 否则内网设备的公网 IPv6 出站会被当成“外部扫描源”。
        if local_tick == 0 || local.empty() {
            local = local_networks();
        }
        local_tick = local_tick.wrapping_add(1) % 60;
        // enforce 下 ban 表若缺失（nft 被别的进程清过），就地重建一次。
        if cfg_arc.mode == "enforce" && !ban_ready_shared.load(Ordering::Relaxed) {
            match nft_apply_ban_table(&cfg_arc) {
                Ok(_) => ban_ready_shared.store(true, Ordering::Relaxed),
                Err(e) => log(&cfg_arc, &format!("ban table retry failed: {e}")),
            }
        }
        let now = Instant::now();
        // 每轮取一次影子名单快照，避免逐连接加锁。
        let shadow_snap: Option<PrefixSet> = if cfg_arc.shadow_urls.is_empty() {
            None
        } else {
            let g = shadow_shared.read().unwrap();
            if g.is_empty() { None } else { Some(g.clone()) }
        };
        let text = fs::read_to_string("/proc/net/nf_conntrack").ok();
        st.conntrack = text.is_some();
        let mut cur = HashSet::new();
        // 当前仍在 [UNREPLIED] 状态（对端只发包、无回包）的连接数，按源聚合。
        // 这是区分“真实服务连接”和“扫描/探测”的关键证据。
        let mut unreplied_live: HashMap<IpAddr, usize> = HashMap::new();
        if let Some(text) = text {
            for line in text.lines() {
                let Some((key, src, dst, dport, syn, unreplied)) = parse_conntrack(line) else { continue };
                cur.insert(key.clone());
                // 方向判定：目标是本机/内网地址且源在外部，才算入站。
                // 否则内网设备经 NAT66/公网 v6 出站时，源地址是公网地址，
                // 会被误当成“外部扫描源”。
                let inbound = local.contains(dst) && !local.contains(src);
                if !inbound {
                    continue;
                }
                if unreplied {
                    *unreplied_live.entry(src).or_insert(0) += 1;
                }
                if prev.contains(&key) {
                    continue;
                }
                st.events += 1;
                if let Some(sh) = &shadow_snap {
                    if !is_private(src) && sh.contains(src) {
                        shadow_hits_shared.fetch_add(1, Ordering::Relaxed);
                        let due = shadow_last_log
                            .get(&src)
                            .map(|t| t.elapsed().as_secs() >= 30)
                            .unwrap_or(true);
                        if due {
                            shadow_last_log.insert(src, now);
                            log(&cfg_arc, &format!("shadow feed match {src} (not banned)"));
                        }
                    }
                }
                let w = windows.entry(src).or_default();
                w.push(syn, dport, now);
            }
        }
        prev = cur;
        {
            let mut b = banned2.lock().unwrap();
            // 封禁表存的是截止时刻，允许不同源使用不同 TTL（升级封禁）。
            b.retain(|_, t| *t > now);
        }
        // 行为阈值。配置里的 conn_rate/port_scan_ports 很容易被误设得过低；
        // 这里设置绝对下限，并要求连续 3 个采样窗口命中，避免把
        // 手机/PC 的正常并发连接当成扫描。
        // 关键前提：windows 里只统计“入站新连接”（由 local_networks 判定），
        // 内网设备出站（含公网 IPv6）不会进入这里。
        for (src, w) in windows.iter_mut() {
            w.trim(now);
            if allow.contains(*src) || is_private(*src) || local.contains(*src) {
                continue;
            }
            let conn = w.conn();
            let syn = w.syn();
            let ports = w.ports();
            let unreplied = *unreplied_live.get(src).unwrap_or(&0);
            let conn_gate = cfg_arc.conn_rate.max(160);
            let port_gate = cfg_arc.port_scan_ports.max(24);
            let syn_gate = cfg_arc.syn_rate.max(40);
            // 扫描的本质是“大量连接没有回包”。只看连接数/端口数会把
            // 运营商 NAT 后的正常多连接、CDN 多路复用也算进去，必须叠加
            // 未回包证据（unreplied）。三档判定：
            //   1) 端口扫描：访问端口数多 + 至少 8 个无回包连接
            //   2) SYN 洪水：SYN 多 + 四分之一以上无回包
            //   3) 高频连接：连接数多 + 端口数多 + 过半无回包
            let port_scan = ports >= port_gate && unreplied >= 8;
            let syn_flood = syn >= syn_gate && unreplied >= syn_gate / 4;
            let many_conn = conn >= conn_gate && ports >= port_gate && unreplied * 2 >= conn;
            let abs_trigger = port_scan || syn_flood || many_conn;
            // EWMA 基线：每源连接数的慢速均值，用于发现“相对自身明显异常”的突发。
            let mut baseline_hit = false;
            if cfg_arc.baseline_enabled {
                let e = baseline_ewma.entry(*src).or_insert(conn as f64);
                let n = baseline_samp.entry(*src).or_insert(0);
                *n = n.saturating_add(1);
                if *n > 1 {
                    *e = *e * 0.8 + (conn as f64) * 0.2;
                }
                let warm = cfg_arc.baseline_warmup.max(2);
                let factor = cfg_arc.baseline_factor.max(1.5);
                baseline_hit = *n >= warm && *e > 1.0 && (conn as f64) > *e * factor;
            }
            if baseline_hit {
                st.baseline_would_ban += 1;
            }
            let trigger = abs_trigger || (baseline_hit && cfg_arc.baseline_enforce);
            if !trigger {
                baseline_hits.remove(src);
                continue;
            }
            let hits = baseline_hits.entry(*src).or_insert(0);
            *hits += 1;
            if *hits < 3 {
                continue;
            }
            // 升级封禁：同一源在 strike_window 内反复触发，TTL 按次数翻倍，上限 ban_ttl_max。
            let ttl = {
                let e = strikes.entry(*src).or_insert((now, 0));
                if now.duration_since(e.0).as_secs() >= cfg_arc.strike_window {
                    e.1 = 0;
                }
                e.0 = now;
                e.1 = e.1.saturating_add(1);
                let cap = cfg_arc.ban_ttl_max.max(cfg_arc.ban_ttl);
                cfg_arc.ban_ttl.saturating_mul(e.1 as u64).min(cap)
            };
            let mut b = banned2.lock().unwrap();
            if b.contains_key(src) || b.len() >= cfg_arc.max_bans {
                continue;
            }
            b.insert(*src, now + Duration::from_secs(ttl));
            st.triggers += 1;
            st.last = format!("{} conn={} syn={} ports={} unreplied={} hits={} ttl={}", src, conn, syn, ports, unreplied, hits, ttl);
            log(&cfg_arc, &format!("trigger {} conn={} syn={} ports={} unreplied={} hits={} ttl={}", src, conn, syn, ports, unreplied, hits, ttl));
            if cfg_arc.mode == "enforce" && nft_ready_shared.load(Ordering::Relaxed) {
                match nft_ban(&cfg_arc, *src, ttl) {
                    Ok(_) => {
                        st.blocked_hits += 1;
                        log(&cfg_arc, &format!("ban {} ttl={}s", src, ttl));
                    }
                    Err(e) => log(&cfg_arc, &format!("ban {} failed: {e}", src)),
                }
            }
        }
        st.lists = block_shared.read().unwrap().len();
        st.bans = banned2.lock().unwrap().len();
        st.shadow_feed_match = shadow_hits_shared.load(Ordering::Relaxed) as u64;
        st.nft_ready = nft_ready_shared.load(Ordering::Relaxed);
        st.nft_elements = nft_elems_shared.load(Ordering::Relaxed);
        st.nft_out_elements = nft_out_elems_shared.load(Ordering::Relaxed);
        st.errors = errs_shared.lock().unwrap().clone();
        // 内存表定期回收，避免长时间运行后 HashMap 无界增长。
        // 注意：只留被 ban 的源会把这个时段真实的活跃源窗口全丢，
        // 之后几分钟的扫描都统计不到（漏报）。这里按“窗口内还有事件”保留。
        if windows.len() > 4096 {
            windows.retain(|_, w| {
                w.trim(now);
                w.conn() > 0
            });
        }
        if baseline_ewma.len() > 8192 {
            baseline_ewma.retain(|k, _| windows.contains_key(k));
            baseline_samp.retain(|k, _| windows.contains_key(k));
        }
        if strikes.len() > 4096 {
            strikes.retain(|_, (t, _)| now.duration_since(*t).as_secs() < cfg_arc.strike_window);
        }
        if shadow_last_log.len() > 2048 {
            shadow_last_log.retain(|_, t| t.elapsed().as_secs() < 300);
        }
        st.updated = now_ms();
        if st.lists > 0 && st.last == "lists loading" { st.last = "lists loaded".to_string(); }
        write_status(&cfg_arc, &st);
        thread::sleep(Duration::from_secs(2));
    }
}
