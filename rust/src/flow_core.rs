// NetSanitizer P0 flow observer (Rust) — AF_PACKET capture + in-process flow table.
//
// 该模块只做只读观察：抓取 br-lan 上与外部通信的 TCP/UDP 包，维护活跃流、
// 计算包长/IAT/方向等特征，并输出 latest.json、status.json、closed.jsonl。
// 不修改 nft/iptables，不转发、不终止连接。

use serde::Serialize;
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, CString};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const ETH_P_ALL: u16 = 0x0003;
const ETH_IPV4: u16 = 0x0800;
const ETH_IPV6: u16 = 0x86dd;
const ETH_VLAN: u16 = 0x8100;
const ETH_QINQ: u16 = 0x88a8;
const SOL_PACKET: i32 = 263;
const PACKET_ADD_MEMBERSHIP: i32 = 1;
const PACKET_MR_PROMISC: u16 = 1;
// PACKET_STATISTICS 读取后内核会清零计数器，调用方需要累加到自己的统计里。
const PACKET_STATISTICS: i32 = 6;
const CAPTURE_BATCH_MAX: usize = 64;
const CAPTURE_BATCH_MS: u64 = 2;

const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_ACK: u8 = 0x10;

#[derive(Clone, Debug)]
pub struct Config {
    pub iface: String,
    pub interval: Duration,
    pub tcp_idle: Duration,
    pub udp_idle: Duration,
    pub max_flows: usize,
    pub max_output: usize,
    pub out_dir: String,
    pub quic_sniff: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            iface: "br-lan".into(),
            interval: Duration::from_secs(1),
            tcp_idle: Duration::from_secs(180),
            udp_idle: Duration::from_secs(30),
            max_flows: 50_000,
            max_output: 2_000,
            out_dir: "/tmp/netsanitizer-flow".into(),
            quic_sniff: false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Packet {
    pub time: SystemTime,
    pub instant: Instant,
    pub iface: Arc<str>,
    pub src_ip: [u8; 16],
    pub dst_ip: [u8; 16],
    pub family: u8,
    pub src_port: u16,
    pub dst_port: u16,
    pub proto: u8,
    pub length: u32,
    pub tcp_flags: u8,
    pub src_lan: bool,
    pub dst_lan: bool,
    pub payload: Vec<u8>,
    /// TCP/443 上从 TLS ClientHello 解析出的 SNI；只用于观察与 DFI 标签，
    /// 不参与拦截。UDP/443 的 SNI 仍由 quicsni 模块单独输出。
    pub sni: String,
}

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct TcpFlags {
    pub syn: u64,
    pub fin: u64,
    pub rst: u64,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct PacketSample {
    pub dir: String,
    pub len: u32,
    pub offset_ms: i64,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Record {
    pub id: String,
    pub state: String,
    pub iface: String,
    pub client: String,
    pub client_port: u16,
    pub server: String,
    pub server_port: u16,
    pub proto: String,
    pub first_seen: String,
    pub last_seen: String,
    pub duration_ms: i64,
    pub packets: u64,
    pub bytes: u64,
    pub up_packets: u64,
    pub down_packets: u64,
    pub up_bytes: u64,
    pub down_bytes: u64,
    pub pkt_len_bins: [u64; 8],
    pub iat_bins: [u64; 8],
    pub bursts: u64,
    pub dir_switches: u64,
    pub max_gap_ms: i64,
    pub tcp_flags: TcpFlags,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub sni: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub first_packets: Vec<PacketSample>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Key {
    family: u8,
    a: [u8; 16],
    b: [u8; 16],
    pa: u16,
    pb: u16,
    proto: u8,
}

#[derive(Debug)]
struct Flow {
    iface: String,
    client: [u8; 16],
    client_port: u16,
    server: [u8; 16],
    server_port: u16,
    family: u8,
    proto: u8,
    first_wall: SystemTime,
    last_wall: SystemTime,
    first_instant: Instant,
    last_instant: Instant,
    packets: u64,
    bytes: u64,
    up_packets: u64,
    down_packets: u64,
    up_bytes: u64,
    down_bytes: u64,
    pkt_len_bins: [u64; 8],
    iat_bins: [u64; 8],
    bursts: u64,
    dir_switches: u64,
    max_gap: Duration,
    last_up: bool,
    last_dir_set: bool,
    syn: u64,
    fin: u64,
    rst: u64,
    samples: Vec<PacketSample>,
    sni: String,
}

// ---------------------------------------------------------------------------
// 时间

pub fn format_rfc3339(t: SystemTime) -> String {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs() as i64;
    let nanos = d.subsec_nanos();
    let off = local_offset_seconds();
    let local = secs.saturating_add(off);
    let days = if local < 0 { (local - 86399) / 86400 } else { local / 86400 };
    let sod = local - days * 86400;
    let (y, m, d) = civil_from_days(days);
    let hh = sod / 3600;
    let mm = (sod % 3600) / 60;
    let ss = sod % 60;
    let mut out = format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}", y, m, d, hh, mm, ss);
    if nanos > 0 {
        let mut frac = format!("{:09}", nanos);
        while frac.ends_with('0') {
            frac.pop();
        }
        out.push('.');
        out.push_str(&frac);
    }
    if off == 0 { out.push('Z'); } else { out.push_str(&format_offset(off)); }
    out
}

fn local_offset_seconds() -> i64 {
    static OFF: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
    *OFF.get_or_init(|| {
        if let Some(tz) = std::env::var("TZ").ok().filter(|s| !s.trim().is_empty()) {
            if let Some(v) = parse_tz_offset(&tz) { return v; }
        }
        if let Ok(tz) = fs::read_to_string("/etc/TZ") {
            if let Some(v) = parse_tz_offset(tz.trim()) { return v; }
        }
        0
    })
}

// 精简固件通常只提供 /etc/TZ 的 POSIX 写法（如 CST-8），没有 zoneinfo。
// 这里解析固定的 UTC 偏移；Asia/Shanghai 等常见名称直接映射。
fn parse_tz_offset(tz: &str) -> Option<i64> {
    let t = tz.trim().trim_start_matches(':');
    if t.is_empty() { return None; }
    let lower = t.to_ascii_lowercase();
    if lower.contains("shanghai") || lower.contains("chongqing") || lower.contains("taipei") || lower.contains("hong_kong") {
        return Some(8 * 3600);
    }
    if lower == "utc" || lower == "gmt" || lower == "etc/utc" || lower == "etc/gmt" {
        return Some(0);
    }
    let bytes = t.as_bytes();
    let mut i = 0usize;
    if i < bytes.len() && bytes[i] == b'<' {
        while i < bytes.len() && bytes[i] != b'>' { i += 1; }
        if i < bytes.len() { i += 1; }
    } else {
        while i < bytes.len() && (bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') { i += 1; }
    }
    if i >= bytes.len() { return None; }
    // POSIX 的 offset 是「本地时间相对 UTC 的西向偏移」：
    // CST-8 -> UTC+8；EST5 -> UTC-5；UTC0 -> 0。
    let utc_sign = match bytes[i] {
        b'-' => 1i64,
        b'+' => -1i64,
        _ if bytes[i].is_ascii_digit() => -1i64,
        _ => return None,
    };
    if bytes[i] == b'-' || bytes[i] == b'+' {
        i += 1;
    }
    let mut hours = 0i64;
    let mut digits = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        hours = hours * 10 + (bytes[i] - b'0') as i64;
        i += 1;
        digits += 1;
    }
    if digits == 0 { return None; }
    let mut mins = 0i64;
    if i < bytes.len() && bytes[i] == b':' {
        i += 1;
        let mut d2 = 0;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            mins = mins * 10 + (bytes[i] - b'0') as i64;
            i += 1;
            d2 += 1;
        }
        if d2 == 0 { return None; }
    }
    Some(utc_sign * (hours * 3600 + mins * 60))
}

fn format_offset(off: i64) -> String {
    let sign = if off < 0 { '-' } else { '+' };
    let a = off.abs();
    format!("{}{:02}:{:02}", sign, a / 3600, (a % 3600) / 60)
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    (y + if m <= 2 { 1 } else { 0 }, m, d)
}

// ---------------------------------------------------------------------------
// 流表

fn endpoint_less(a: [u8; 16], ap: u16, b: [u8; 16], bp: u16) -> bool {
    match a.cmp(&b) {
        Ordering::Less => true,
        Ordering::Greater => false,
        Ordering::Equal => ap < bp,
    }
}

fn make_key(p: &Packet) -> Key {
    let (mut a, mut b, mut pa, mut pb) = (p.src_ip, p.dst_ip, p.src_port, p.dst_port);
    if !endpoint_less(a, pa, b, pb) {
        std::mem::swap(&mut a, &mut b);
        std::mem::swap(&mut pa, &mut pb);
    }
    Key { family: p.family, a, b, pa, pb, proto: p.proto }
}

fn ip_string(ip: [u8; 16], family: u8) -> String {
    if family == 4 {
        format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
    } else {
        format!(
            "{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}",
            ip[0], ip[1], ip[2], ip[3], ip[4], ip[5], ip[6], ip[7],
            ip[8], ip[9], ip[10], ip[11], ip[12], ip[13], ip[14], ip[15]
        )
    }
}

fn proto_name(p: u8) -> String {
    match p {
        6 => "tcp".into(),
        17 => "udp".into(),
        _ => format!("ip-{}", p),
    }
}

fn packet_len_bin(n: u32) -> usize {
    match n {
        0..=63 => 0,
        64..=127 => 1,
        128..=255 => 2,
        256..=511 => 3,
        512..=1023 => 4,
        1024..=1279 => 5,
        1280..=1499 => 6,
        _ => 7,
    }
}

fn iat_bin(d: Duration) -> usize {
    let ms = d.as_millis();
    if ms < 1 { 0 }
    else if ms < 5 { 1 }
    else if ms < 20 { 2 }
    else if ms < 100 { 3 }
    else if ms < 500 { 4 }
    else if ms < 1000 { 5 }
    else if ms < 2000 { 6 }
    else { 7 }
}

fn new_flow(p: &Packet) -> Flow {
    let (mut client, mut client_port, mut server, mut server_port) =
        (p.src_ip, p.src_port, p.dst_ip, p.dst_port);
    if p.proto == 6 && (p.tcp_flags & TCP_SYN) != 0 && (p.tcp_flags & TCP_ACK) != 0 {
        std::mem::swap(&mut client, &mut server);
        std::mem::swap(&mut client_port, &mut server_port);
    } else if p.dst_lan && !p.src_lan {
        std::mem::swap(&mut client, &mut server);
        std::mem::swap(&mut client_port, &mut server_port);
    }
    Flow {
        iface: p.iface.to_string(),
        client,
        client_port,
        server,
        server_port,
        family: p.family,
        proto: p.proto,
        first_wall: p.time,
        last_wall: p.time,
        first_instant: p.instant,
        last_instant: p.instant,
        packets: 0,
        bytes: 0,
        up_packets: 0,
        down_packets: 0,
        up_bytes: 0,
        down_bytes: 0,
        pkt_len_bins: [0; 8],
        iat_bins: [0; 8],
        bursts: 0,
        dir_switches: 0,
        max_gap: Duration::ZERO,
        last_up: false,
        last_dir_set: false,
        syn: 0,
        fin: 0,
        rst: 0,
        samples: Vec::new(),
        sni: String::new(),
    }
}

impl Flow {
    fn add(&mut self, p: &Packet) {
        let up = p.src_ip == self.client && p.src_port == self.client_port;
        // 一条流只保留首次看到的 SNI；TLS 会话中后续包不需要重复解析。
        if self.sni.is_empty() && !p.sni.is_empty() {
            self.sni = p.sni.clone();
        }
        if self.packets > 0 {
            let gap = p.instant.saturating_duration_since(self.last_instant);
            if !gap.is_zero() {
                self.iat_bins[iat_bin(gap)] += 1;
                if gap > self.max_gap {
                    self.max_gap = gap;
                }
                if gap > Duration::from_millis(200) {
                    self.bursts += 1;
                }
            }
            if self.last_dir_set && up != self.last_up {
                self.dir_switches += 1;
            }
        }
        if self.packets == 0 {
            self.bursts = 1;
        }
        self.last_up = up;
        self.last_dir_set = true;
        self.last_wall = p.time;
        self.last_instant = p.instant;
        self.packets += 1;
        self.bytes += p.length as u64;
        self.pkt_len_bins[packet_len_bin(p.length)] += 1;
        if up {
            self.up_packets += 1;
            self.up_bytes += p.length as u64;
        } else {
            self.down_packets += 1;
            self.down_bytes += p.length as u64;
        }
        if p.proto == 6 {
            if (p.tcp_flags & TCP_SYN) != 0 { self.syn += 1; }
            if (p.tcp_flags & TCP_FIN) != 0 { self.fin += 1; }
            if (p.tcp_flags & TCP_RST) != 0 { self.rst += 1; }
        }
        if self.samples.len() < 16 {
            self.samples.push(PacketSample {
                dir: if up { "up".into() } else { "down".into() },
                len: p.length,
                offset_ms: p.instant.saturating_duration_since(self.first_instant).as_millis() as i64,
            });
        }
    }

    fn record(&self, state: &str, with_samples: bool) -> Record {
        let dur = self.last_instant.saturating_duration_since(self.first_instant).as_millis() as i64;
        Record {
            id: format!("{}:{}>{}:{}/{}", ip_string(self.client, self.family), self.client_port,
                ip_string(self.server, self.family), self.server_port, proto_name(self.proto)),
            state: state.into(),
            iface: self.iface.clone(),
            client: ip_string(self.client, self.family),
            client_port: self.client_port,
            server: ip_string(self.server, self.family),
            server_port: self.server_port,
            proto: proto_name(self.proto),
            first_seen: format_rfc3339(self.first_wall),
            last_seen: format_rfc3339(self.last_wall),
            duration_ms: dur,
            packets: self.packets,
            bytes: self.bytes,
            up_packets: self.up_packets,
            down_packets: self.down_packets,
            up_bytes: self.up_bytes,
            down_bytes: self.down_bytes,
            pkt_len_bins: self.pkt_len_bins,
            iat_bins: self.iat_bins,
            bursts: self.bursts,
            dir_switches: self.dir_switches,
            max_gap_ms: self.max_gap.as_millis() as i64,
            tcp_flags: TcpFlags { syn: self.syn, fin: self.fin, rst: self.rst },
            sni: self.sni.clone(),
            first_packets: if with_samples { self.samples.clone() } else { Vec::new() },
        }
    }
}

pub struct Table {
    flows: HashMap<Key, Flow>,
    max_flows: usize,
    tcp_idle: Duration,
    udp_idle: Duration,
}

impl Table {
    pub fn new(cfg: &Config) -> Self {
        let max_flows = if cfg.max_flows == 0 { 50_000 } else { cfg.max_flows };
        let tcp_idle = if cfg.tcp_idle.is_zero() { Duration::from_secs(180) } else { cfg.tcp_idle };
        let udp_idle = if cfg.udp_idle.is_zero() { Duration::from_secs(30) } else { cfg.udp_idle };
        Self { flows: HashMap::new(), max_flows, tcp_idle, udp_idle }
    }

    #[allow(dead_code)]
    pub fn active(&self) -> usize { self.flows.len() }

    pub fn add(&mut self, p: &Packet) {
        let k = make_key(p);
        match self.flows.get_mut(&k) {
            Some(f) => f.add(p),
            None => {
                let mut f = new_flow(p);
                f.add(p);
                self.flows.insert(k, f);
            }
        }
    }

    pub fn expire(&mut self, now: Instant) -> Vec<Record> {
        let mut closed = Vec::new();
        let mut expired = Vec::new();
        for (k, f) in self.flows.iter() {
            let idle = if f.proto == 17 { self.udp_idle } else { self.tcp_idle };
            if now.saturating_duration_since(f.last_instant) >= idle {
                expired.push(*k);
            }
        }
        for k in expired {
            if let Some(f) = self.flows.remove(&k) {
                closed.push(f.record("closed", true));
            }
        }
        let excess = self.flows.len().saturating_sub(self.max_flows);
        if excess > 0 {
            let mut keys: Vec<Key> = self.flows.keys().copied().collect();
            keys.sort_by_key(|k| self.flows.get(k).map(|f| f.last_instant).unwrap_or(now));
            for k in keys.into_iter().take(excess) {
                if let Some(f) = self.flows.remove(&k) {
                    closed.push(f.record("closed", true));
                }
            }
        }
        closed
    }

    pub fn snapshot(&self, max: usize) -> (usize, Vec<Record>, SystemTime) {
        let total = self.flows.len();
        let now = SystemTime::now();
        let mut all: Vec<&Flow> = self.flows.values().collect();
        if max == 0 || total <= max {
            let recs = all.iter().map(|f| f.record("active", false)).collect();
            return (total, recs, now);
        }
        all.sort_by(|a, b| {
            b.bytes.cmp(&a.bytes).then_with(|| b.last_instant.cmp(&a.last_instant))
        });
        let recs = all.iter().take(max).map(|f| f.record("active", false)).collect();
        (total, recs, now)
    }
}

// ---------------------------------------------------------------------------
// 接口地址与 AF_PACKET

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct LocalKey { family: u8, ip: [u8; 16] }

#[derive(Clone, Copy, Debug)]
struct Net { family: u8, addr: [u8; 16], prefix: u8 }

fn in_nets(ip: [u8; 16], family: u8, nets: &[Net]) -> bool {
    for n in nets {
        if n.family != family { continue; }
        let bytes = if family == 4 { 4 } else { 16 };
        let full = (n.prefix / 8) as usize;
        let rem = (n.prefix % 8) as u8;
        if full > bytes { continue; }
        if ip[..full] != n.addr[..full] { continue; }
        if rem == 0 { return true; }
        if full >= bytes { return true; }
        let mask = 0xffu8 << (8 - rem);
        if (ip[full] & mask) == (n.addr[full] & mask) { return true; }
    }
    false
}

fn is_multicast(ip: [u8; 16], family: u8) -> bool {
    if family == 4 { ip[0] >= 224 && ip[0] <= 239 } else { ip[0] == 0xff }
}

fn htons(v: u16) -> u16 { v.to_be() }

unsafe fn local_ip_set(iface: &str) -> (HashSet<LocalKey>, Vec<Net>) {
    let mut set = HashSet::new();
    let mut nets = Vec::new();
    let mut addrs: *mut libc::ifaddrs = std::ptr::null_mut();
    if libc::getifaddrs(&mut addrs) != 0 { return (set, nets); }
    let mut cur = addrs;
    while !cur.is_null() {
        let name = CStr::from_ptr((*cur).ifa_name).to_string_lossy();
        if name == iface {
            let addr = (*cur).ifa_addr;
            let mask = (*cur).ifa_netmask;
            if !addr.is_null() {
                let fam = (*addr).sa_family as i32;
                if fam == libc::AF_INET {
                    let sin = addr as *const libc::sockaddr_in;
                    let ip = (*sin).sin_addr.s_addr.to_ne_bytes();
                    let mut key = LocalKey { family: 4, ip: [0; 16] };
                    key.ip[..4].copy_from_slice(&ip);
                    set.insert(key);
                    let mut net = Net { family: 4, addr: [0; 16], prefix: 32 };
                    net.addr[..4].copy_from_slice(&ip);
                    if !mask.is_null() {
                        let m = mask as *const libc::sockaddr_in;
                        net.prefix = u32::from_ne_bytes((*m).sin_addr.s_addr.to_ne_bytes()).count_ones() as u8;
                    }
                    nets.push(net);
                } else if fam == libc::AF_INET6 {
                    let sin6 = addr as *const libc::sockaddr_in6;
                    let ip = (*sin6).sin6_addr.s6_addr;
                    let key = LocalKey { family: 6, ip };
                    set.insert(key);
                    let mut net = Net { family: 6, addr: ip, prefix: 128 };
                    if !mask.is_null() {
                        let m = mask as *const libc::sockaddr_in6;
                        let mb = (*m).sin6_addr.s6_addr;
                        let mut p = 0u8;
                        for b in mb { p += b.count_ones() as u8; }
                        net.prefix = p;
                    }
                    nets.push(net);
                }
            }
        }
        cur = (*cur).ifa_next;
    }
    libc::freeifaddrs(addrs);
    (set, nets)
}

pub struct Capture {
    fd: i32,
    iface: Arc<str>,
    skip: HashSet<LocalKey>,
    nets: Vec<Net>,
}

impl Capture {
    pub fn close(&self) {
        if self.fd >= 0 {
            unsafe { libc::close(self.fd); }
        }
    }

    // PACKET_STATISTICS 是 AF_PACKET 暴露的唯一可靠丢包来源。读取后内核清零，
    // 所以在 capture 线程里按批累加到 Stats.dropped，而不是覆盖写。
    fn read_drops(&self) -> u64 {
        #[repr(C)]
        struct PacketStats { packets: u32, drops: u32 }
        let mut st = PacketStats { packets: 0, drops: 0 };
        let mut len = std::mem::size_of::<PacketStats>() as u32;
        let rc = unsafe {
            libc::getsockopt(
                self.fd,
                SOL_PACKET,
                PACKET_STATISTICS,
                &mut st as *mut _ as *mut libc::c_void,
                &mut len,
            )
        };
        if rc == 0 { st.drops as u64 } else { 0 }
    }

    pub fn run(
        &self,
        table: Arc<Mutex<Table>>,
        stats: Arc<Stats>,
        stop: &'static AtomicBool,
        sniffer: Option<Arc<Mutex<crate::quicsni::Sniffer>>>,
        want_payload: bool,
    ) {
        let mut buf = vec![0u8; 64 * 1024];
        // 逐包 table.lock 是旧实现最大的热路径成本。这里先把解析后的 Packet
        // 攒成小批，再一次性持锁写入流表；批大小和最长等待时间都设上限，
        // 既降低锁竞争，也不会让低流量下的流记录延迟太久。
        let mut pending: Vec<Packet> = Vec::with_capacity(CAPTURE_BATCH_MAX);
        let mut last_flush = Instant::now();
        loop {
            if stop.load(AtomicOrdering::SeqCst) { break; }
            let n = unsafe {
                libc::recv(self.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0)
            };
            if n < 0 {
                flush_packets(&table, &mut pending);
                last_flush = Instant::now();
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::WouldBlock || err.raw_os_error() == Some(libc::EAGAIN) {
                    thread::sleep(Duration::from_millis(2));
                    continue;
                }
                if !stop.load(AtomicOrdering::SeqCst) {
                    eprintln!("[netsanitizer-flow] capture {} stopped: {}", self.iface, err);
                }
                break;
            }
            let old = stats.packets.fetch_add(1, AtomicOrdering::Relaxed);
            if old % 4096 == 0 {
                // 每 4096 包读一次内核统计，避免在收包循环里增加 syscall 压力。
                stats.dropped.fetch_add(self.read_drops(), AtomicOrdering::Relaxed);
            }
            let now = SystemTime::now();
            let inst = Instant::now();
            let Some(mut p) = parse_frame(&buf[..n as usize], self.iface.clone(), now, inst, want_payload, true) else {
                stats.parse_errors.fetch_add(1, AtomicOrdering::Relaxed);
                continue;
            };
            if self.skip.contains(&LocalKey { family: p.family, ip: p.src_ip })
                || self.skip.contains(&LocalKey { family: p.family, ip: p.dst_ip }) {
                continue;
            }
            let src_lan = in_nets(p.src_ip, p.family, &self.nets);
            let dst_lan = in_nets(p.dst_ip, p.family, &self.nets);
            if !src_lan && !dst_lan { continue; }
            if src_lan && dst_lan { continue; }
            if is_multicast(p.dst_ip, p.family) { continue; }
            p.src_lan = src_lan;
            p.dst_lan = dst_lan;
            stats.bytes.fetch_add(p.length as u64, AtomicOrdering::Relaxed);
            if let Some(sn) = &sniffer {
                if p.proto == 17 && !p.payload.is_empty() && (p.src_port == 443 || p.dst_port == 443) {
                    if let Ok(mut s) = sn.lock() { s.observe(&p); }
                }
            }
            pending.push(p);
            if pending.len() >= CAPTURE_BATCH_MAX
                || (pending.len() % 16 == 0 && last_flush.elapsed() >= Duration::from_millis(CAPTURE_BATCH_MS))
            {
                flush_packets(&table, &mut pending);
                last_flush = Instant::now();
            }
        }
        flush_packets(&table, &mut pending);
    }
}

fn flush_packets(table: &Mutex<Table>, pending: &mut Vec<Packet>) {
    if pending.is_empty() { return; }
    if let Ok(mut t) = table.lock() {
        for p in pending.iter() {
            t.add(p);
        }
    }
    pending.clear();
}

pub fn open_capture(iface: &str) -> Result<Capture, String> {
    let cname = CString::new(iface).map_err(|_| format!("bad iface {}", iface))?;
    let ifindex = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if ifindex == 0 { return Err(format!("interface {}: not found", iface)); }
    let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, htons(ETH_P_ALL) as i32) };
    if fd < 0 { return Err(format!("socket(AF_PACKET): {}", std::io::Error::last_os_error())); }
    let mut addr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    addr.sll_family = libc::AF_PACKET as u16;
    addr.sll_protocol = htons(ETH_P_ALL);
    addr.sll_ifindex = ifindex as i32;
    if unsafe { libc::bind(fd, &addr as *const _ as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_ll>() as u32) } != 0 {
        let e = std::io::Error::last_os_error();
        unsafe { libc::close(fd); }
        return Err(format!("bind {}: {}", iface, e));
    }
    let rcv = 8 * 1024 * 1024 as libc::c_int;
    unsafe {
        libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, &rcv as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as u32);
    }
    let mreq = libc::packet_mreq {
        mr_ifindex: ifindex as i32,
        mr_type: PACKET_MR_PROMISC,
        mr_alen: 0,
        mr_address: [0; 8],
    };
    unsafe {
        libc::setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mreq as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::packet_mreq>() as u32);
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
        let e = std::io::Error::last_os_error();
        unsafe { libc::close(fd); }
        return Err(format!("setnonblock: {}", e));
    }
    let (skip, nets) = unsafe { local_ip_set(iface) };
    Ok(Capture { fd, iface: Arc::from(iface), skip, nets })
}

impl Drop for Capture {
    fn drop(&mut self) { self.close(); }
}

// ---------------------------------------------------------------------------
// 帧解析

fn be16(b: &[u8]) -> u16 { u16::from_be_bytes([b[0], b[1]]) }

/// 从 TCP 载荷里解析 TLS ClientHello 的 SNI。只处理单包完整的 ClientHello；
/// 分片/ECH 隐藏的 SNI 解析不到时返回 None，不影响流统计。
fn tls_client_hello_sni(b: &[u8]) -> Option<String> {
    if b.len() < 6 || b[0] != 0x16 || b[1] != 0x03 { return None; }
    let rec_len = be16(&b[3..5]) as usize;
    let rec_end = (5 + rec_len).min(b.len());
    if rec_end < 9 || b[5] != 0x01 { return None; }
    let hs_len = ((b[6] as usize) << 16) | ((b[7] as usize) << 8) | b[8] as usize;
    let hs_end = (9 + hs_len).min(rec_end);
    if hs_end < 9 + 34 { return None; }
    let mut p = 9 + 2 + 32;
    let sid = *b.get(p)? as usize;
    p += 1 + sid;
    if p + 2 > hs_end { return None; }
    let cs = be16(&b[p..p + 2]) as usize;
    p += 2 + cs;
    if p + 1 > hs_end { return None; }
    let cm = *b.get(p)? as usize;
    p += 1 + cm;
    if p + 2 > hs_end { return None; }
    let ext_len = be16(&b[p..p + 2]) as usize;
    p += 2;
    let ext_end = (p + ext_len).min(hs_end);
    while p + 4 <= ext_end {
        let typ = be16(&b[p..p + 2]);
        let len = be16(&b[p + 2..p + 4]) as usize;
        p += 4;
        if p + len > ext_end { break; }
        if typ == 0 { // server_name
            let mut q = p;
            if q + 2 > p + len { return None; }
            let list_len = be16(&b[q..q + 2]) as usize;
            q += 2;
            let list_end = (q + list_len).min(p + len);
            while q + 3 <= list_end {
                let nt = b[q];
                let nl = be16(&b[q + 1..q + 3]) as usize;
                q += 3;
                if q + nl > list_end { break; }
                if nt == 0 && nl > 0 && nl <= 255 {
                    if let Ok(raw) = std::str::from_utf8(&b[q..q + nl]) {
                        let host = raw.trim_end_matches('.').to_ascii_lowercase();
                        if !host.is_empty()
                            && host.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
                        {
                            return Some(host);
                        }
                    }
                }
                q += nl;
            }
        }
        p += len;
    }
    None
}

fn parse_frame(frame: &[u8], iface: Arc<str>, now: SystemTime, inst: Instant, want_payload: bool, want_sni: bool) -> Option<Packet> {
    let mut off = 14usize;
    if frame.len() < off { return None; }
    let mut typ = be16(&frame[12..14]);
    while typ == ETH_VLAN || typ == ETH_QINQ {
        if frame.len() < off + 4 { return None; }
        typ = be16(&frame[off + 2..off + 4]);
        off += 4;
    }
    match typ {
        ETH_IPV4 => parse_ipv4(frame, off, iface, now, inst, want_payload, want_sni),
        ETH_IPV6 => parse_ipv6(frame, off, iface, now, inst, want_payload, want_sni),
        _ => None,
    }
}

fn parse_ipv4(frame: &[u8], off: usize, iface: Arc<str>, now: SystemTime, inst: Instant, want_payload: bool, want_sni: bool) -> Option<Packet> {
    if frame.len() < off + 20 { return None; }
    let ihl = (frame[off] & 0x0f) as usize * 4;
    if ihl < 20 || frame.len() < off + ihl { return None; }
    let mut total = be16(&frame[off + 2..off + 4]) as usize;
    if total < ihl || off + total > frame.len() {
        total = frame.len() - off;
    }
    let proto = frame[off + 9];
    let mut p = Packet {
        time: now, instant: inst, iface, src_ip: [0; 16], dst_ip: [0; 16], family: 4,
        src_port: 0, dst_port: 0, proto, length: total as u32, tcp_flags: 0,
        src_lan: false, dst_lan: false, payload: Vec::new(), sni: String::new(),
    };
    p.src_ip[..4].copy_from_slice(&frame[off + 12..off + 16]);
    p.dst_ip[..4].copy_from_slice(&frame[off + 16..off + 20]);
    let l4 = off + ihl;
    match proto {
        6 => {
            if frame.len() < l4 + 20 { return None; }
            p.src_port = be16(&frame[l4..l4 + 2]);
            p.dst_port = be16(&frame[l4 + 2..l4 + 4]);
            p.tcp_flags = frame[l4 + 13];
            if want_sni && (p.src_port == 443 || p.dst_port == 443) {
                let doff = (frame[l4 + 12] >> 4) as usize * 4;
                if doff < 20 { return None; }
                let mut end = off + total;
                if end > frame.len() { end = frame.len(); }
                let start = l4 + doff;
                if end > start {
                    p.sni = tls_client_hello_sni(&frame[start..end]).unwrap_or_default();
                }
            }
        }
        17 => {
            if frame.len() < l4 + 8 { return None; }
            p.src_port = be16(&frame[l4..l4 + 2]);
            p.dst_port = be16(&frame[l4 + 2..l4 + 4]);
            if want_payload && (p.src_port == 443 || p.dst_port == 443) {
                let mut end = off + total;
                if end > frame.len() { end = frame.len(); }
                if end > l4 + 8 { p.payload = frame[l4 + 8..end].to_vec(); }
            }
        }
        _ => return None,
    }
    Some(p)
}

fn parse_ipv6(frame: &[u8], off: usize, iface: Arc<str>, now: SystemTime, inst: Instant, want_payload: bool, want_sni: bool) -> Option<Packet> {
    if frame.len() < off + 40 { return None; }
    let payload_len = be16(&frame[off + 4..off + 6]) as usize;
    let mut length = 40 + payload_len;
    if off + length > frame.len() { length = frame.len() - off; }
    let mut next = frame[off + 6];
    let mut l4 = off + 40;
    loop {
        match next {
            0 | 43 | 60 => {
                if frame.len() < l4 + 8 { return None; }
                next = frame[l4];
                l4 += (frame[l4 + 1] as usize + 1) * 8;
            }
            44 => return None,
            _ => break,
        }
        if l4 > off + length { return None; }
    }
    let mut p = Packet {
        time: now, instant: inst, iface, src_ip: [0; 16], dst_ip: [0; 16], family: 6,
        src_port: 0, dst_port: 0, proto: next, length: length as u32, tcp_flags: 0,
        src_lan: false, dst_lan: false, payload: Vec::new(), sni: String::new(),
    };
    p.src_ip.copy_from_slice(&frame[off + 8..off + 24]);
    p.dst_ip.copy_from_slice(&frame[off + 24..off + 40]);
    match next {
        6 => {
            if frame.len() < l4 + 20 { return None; }
            p.src_port = be16(&frame[l4..l4 + 2]);
            p.dst_port = be16(&frame[l4 + 2..l4 + 4]);
            p.tcp_flags = frame[l4 + 13];
            if want_sni && (p.src_port == 443 || p.dst_port == 443) {
                let doff = (frame[l4 + 12] >> 4) as usize * 4;
                if doff < 20 { return None; }
                let mut end = off + length;
                if end > frame.len() { end = frame.len(); }
                let start = l4 + doff;
                if end > start {
                    p.sni = tls_client_hello_sni(&frame[start..end]).unwrap_or_default();
                }
            }
        }
        17 => {
            if frame.len() < l4 + 8 { return None; }
            p.src_port = be16(&frame[l4..l4 + 2]);
            p.dst_port = be16(&frame[l4 + 2..l4 + 4]);
            if want_payload && (p.src_port == 443 || p.dst_port == 443) {
                let mut end = off + length;
                if end > frame.len() { end = frame.len(); }
                if end > l4 + 8 { p.payload = frame[l4 + 8..end].to_vec(); }
            }
        }
        _ => return None,
    }
    Some(p)
}

// ---------------------------------------------------------------------------
// 输出

#[derive(Serialize)]
pub struct Status {
    pub started_at: String,
    pub updated_at: String,
    pub iface: String,
    pub uptime_sec: i64,
    pub packets: u64,
    pub bytes: u64,
    pub parse_errors: u64,
    // dropped 来自 PACKET_STATISTICS；为 0 说明内核对 AF_PACKET 的接收队列没有丢包。
    pub dropped: u64,
    pub active_flows: usize,
    pub closed_flows: u64,
    pub snapshots: u64,
    pub last_snapshot: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quic_sni: Option<crate::quicsni::Status>,
}

#[derive(Serialize)]
pub struct Snapshot {
    pub generated_at: String,
    pub total_flows: usize,
    pub shown: usize,
    pub flows: Vec<Record>,
}

#[derive(Default)]
pub struct Stats {
    pub packets: AtomicU64,
    pub bytes: AtomicU64,
    pub parse_errors: AtomicU64,
    pub dropped: AtomicU64,
}

pub struct Writer { dir: PathBuf }

impl Writer {
    pub fn new(dir: &str) -> Result<Self, String> {
        let d = if dir.is_empty() { "/tmp/netsanitizer-flow" } else { dir };
        fs::create_dir_all(d).map_err(|e| format!("mkdir {}: {}", d, e))?;
        Ok(Self { dir: PathBuf::from(d) })
    }

    pub fn write_snapshot(&self, snap: &Snapshot, st: &Status) -> Result<(), String> {
        write_json_atomic(&self.dir.join("latest.json"), snap)?;
        write_json_atomic(&self.dir.join("status.json"), st)
    }

    pub fn append_closed(&self, recs: &[Record]) -> Result<(), String> {
        if recs.is_empty() { return Ok(()); }
        let path = self.dir.join("closed.jsonl");
        if let Ok(meta) = fs::metadata(&path) {
            if meta.len() > 32 * 1024 * 1024 {
                let _ = fs::remove_file(path.with_extension("jsonl.1"));
                let _ = fs::rename(&path, path.with_extension("jsonl.1"));
            }
        }
        let mut f = OpenOptions::new().create(true).append(true).open(&path)
            .map_err(|e| format!("open {}: {}", path.display(), e))?;
        let mut buf = Vec::new();
        for r in recs {
            serde_json::to_writer(&mut buf, r).map_err(|e| format!("encode closed: {}", e))?;
            buf.push(b'\n');
        }
        f.write_all(&buf).map_err(|e| format!("append closed: {}", e))
    }
}

pub fn write_json_atomic<T: Serialize>(path: &Path, v: &T) -> Result<(), String> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("out.json");
    let tmp = dir.join(format!(".{}.tmp-{}-{}", name, std::process::id(), monotonic_counter()));
    let mut f = fs::File::create(&tmp).map_err(|e| format!("create {}: {}", tmp.display(), e))?;
    let mut buf = serde_json::to_vec(v).map_err(|e| format!("encode {}: {}", name, e))?;
    buf.push(b'\n');
    f.write_all(&buf).map_err(|e| format!("write {}: {}", tmp.display(), e))?;
    let _ = f.set_permissions(fs::Permissions::from_mode(0o644));
    drop(f);
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("rename {}: {}", path.display(), e)
    })
}

fn monotonic_counter() -> u64 {
    static N: AtomicU64 = AtomicU64::new(0);
    N.fetch_add(1, AtomicOrdering::Relaxed)
}

// ---------------------------------------------------------------------------
// 测试

#[cfg(test)]
mod tests {
    use super::*;

    fn ip4(a: u8, b: u8, c: u8, d: u8) -> [u8; 16] {
        let mut v = [0u8; 16];
        v[..4].copy_from_slice(&[a, b, c, d]);
        v
    }

    fn tcp(t: Instant, src: [u8; 16], dst: [u8; 16], sp: u16, dp: u16, flags: u8, n: u32) -> Packet {
        Packet {
            time: SystemTime::now(), instant: t, iface: Arc::from("br-lan"), src_ip: src, dst_ip: dst,
            family: 4, src_port: sp, dst_port: dp, proto: 6, length: n, tcp_flags: flags,
            src_lan: false, dst_lan: false, payload: Vec::new(), sni: String::new(),
        }
    }

    fn hello(host: &str) -> Vec<u8> {
        let host = host.as_bytes();
        let sn_ext = 2 + 1 + 2 + host.len();
        let ext_total = 2 + 4 + sn_ext;
        let body_len = 2 + 32 + 1 + 2 + 2 + 1 + 1 + ext_total;
        let mut b = vec![0x16, 0x03, 0x01, 0, 0, 0x01, 0, 0, 0];
        b[3] = ((4 + body_len) >> 8) as u8;
        b[4] = ((4 + body_len) & 0xff) as u8;
        b[6] = ((body_len >> 16) & 0xff) as u8;
        b[7] = ((body_len >> 8) & 0xff) as u8;
        b[8] = (body_len & 0xff) as u8;
        b.extend_from_slice(&[0x03, 0x03]);
        b.extend_from_slice(&[0u8; 32]);
        b.push(0); // session id
        b.extend_from_slice(&[0, 2, 0x13, 0x01]); // cipher suites
        b.extend_from_slice(&[1, 0]); // compression
        b.extend_from_slice(&((ext_total >> 8) as u8).to_be_bytes());
        b.extend_from_slice(&((ext_total & 0xff) as u8).to_be_bytes());
        b.extend_from_slice(&[0, 0]); // server_name type
        b.extend_from_slice(&((sn_ext >> 8) as u8).to_be_bytes());
        b.extend_from_slice(&((sn_ext & 0xff) as u8).to_be_bytes());
        b.extend_from_slice(&(((1 + 2 + host.len()) >> 8) as u8).to_be_bytes());
        b.extend_from_slice(&(((1 + 2 + host.len()) & 0xff) as u8).to_be_bytes());
        b.push(0);
        b.extend_from_slice(&((host.len() >> 8) as u8).to_be_bytes());
        b.extend_from_slice(&((host.len() & 0xff) as u8).to_be_bytes());
        b.extend_from_slice(host);
        b
    }

    #[test]
    fn parses_tls_client_hello_sni() {
        let b = hello("ads.example.com");
        assert_eq!(tls_client_hello_sni(&b).as_deref(), Some("ads.example.com"));
        assert!(tls_client_hello_sni(&b[..10]).is_none());
        assert!(tls_client_hello_sni(b"not tls").is_none());
    }

    #[test]
    fn directions_and_bins() {
        let mut tab = Table::new(&Config { max_flows: 10, tcp_idle: Duration::from_secs(60), ..Default::default() });
        let c = ip4(192, 168, 10, 145);
        let s = ip4(203, 0, 1, 1);
        let t0 = Instant::now();
        tab.add(&tcp(t0, c, s, 50000, 443, TCP_SYN, 60));
        tab.add(&tcp(t0 + Duration::from_millis(2), s, c, 443, 50000, TCP_SYN | TCP_ACK, 60));
        tab.add(&tcp(t0 + Duration::from_millis(20), c, s, 50000, 443, TCP_ACK, 1200));
        tab.add(&tcp(t0 + Duration::from_millis(25), s, c, 443, 50000, TCP_ACK, 1400));
        let (total, recs, _) = tab.snapshot(10);
        assert_eq!(total, 1);
        assert_eq!(recs.len(), 1);
        let r = &recs[0];
        assert_eq!(r.client, "192.168.10.145");
        assert_eq!(r.server, "203.0.1.1");
        assert_eq!((r.packets, r.up_packets, r.down_packets), (4, 2, 2));
        assert_eq!(r.pkt_len_bins[0], 2);
        assert_eq!(r.pkt_len_bins[5], 1);
        assert_eq!(r.pkt_len_bins[6], 1);
        assert_eq!(r.bursts, 1);
    }

    #[test]
    fn syn_ack_swaps_client() {
        let mut tab = Table::new(&Config { max_flows: 10, ..Default::default() });
        let s = ip4(10, 0, 0, 1);
        let c = ip4(192, 168, 1, 2);
        tab.add(&tcp(Instant::now(), s, c, 443, 50000, TCP_SYN | TCP_ACK, 60));
        let (_, recs, _) = tab.snapshot(1);
        assert_eq!(recs[0].client, "192.168.1.2");
        assert_eq!(recs[0].server, "10.0.0.1");
        assert_eq!((recs[0].up_packets, recs[0].down_packets), (0, 1));
    }

    #[test]
    fn expire_closes() {
        let mut tab = Table::new(&Config { max_flows: 10, tcp_idle: Duration::from_secs(60), ..Default::default() });
        let c = ip4(1, 2, 3, 4);
        let s = ip4(5, 6, 7, 8);
        let t0 = Instant::now();
        tab.add(&tcp(t0, c, s, 1234, 443, TCP_SYN, 60));
        let closed = tab.expire(t0 + Duration::from_secs(120));
        assert_eq!(closed.len(), 1);
        assert_eq!(closed[0].state, "closed");
        assert_eq!(tab.active(), 0);
    }

    #[test]
    fn snapshot_keeps_largest_and_omits_samples() {
        let mut tab = Table::new(&Config { max_flows: 10, tcp_idle: Duration::from_secs(60), ..Default::default() });
        let c = ip4(192, 168, 10, 145);
        let t0 = Instant::now();
        tab.add(&tcp(t0, c, ip4(10, 0, 0, 1), 1001, 443, TCP_ACK, 100));
        tab.add(&tcp(t0, c, ip4(10, 0, 0, 2), 1002, 443, TCP_ACK, 900));
        tab.add(&tcp(t0, c, ip4(10, 0, 0, 3), 1003, 443, TCP_ACK, 500));
        let (total, recs, _) = tab.snapshot(2);
        assert_eq!(total, 3);
        assert_eq!(recs.len(), 2);
        assert_eq!((recs[0].bytes, recs[1].bytes), (900, 500));
        assert!(recs[0].first_packets.is_empty());
        let closed = tab.expire(t0 + Duration::from_secs(120));
        assert_eq!(closed.len(), 3);
        assert!(!closed[0].first_packets.is_empty());
    }

    #[test]
    fn parse_ipv4_udp() {
        let mut f = vec![0u8; 14 + 20 + 8];
        f[12..14].copy_from_slice(&ETH_IPV4.to_be_bytes());
        f[14] = 0x45;
        f[16..18].copy_from_slice(&28u16.to_be_bytes());
        f[23] = 17;
        f[26..30].copy_from_slice(&[192, 168, 10, 145]);
        f[30..34].copy_from_slice(&[203, 0, 1, 1]);
        f[34..36].copy_from_slice(&5353u16.to_be_bytes());
        f[36..38].copy_from_slice(&53u16.to_be_bytes());
        f[38..40].copy_from_slice(&8u16.to_be_bytes());
        let p = parse_frame(&f, Arc::from("br-lan"), SystemTime::now(), Instant::now(), false, true).unwrap();
        assert_eq!((p.family, p.proto, p.length), (4, 17, 28));
        assert_eq!((p.src_port, p.dst_port), (5353, 53));
        assert_eq!(ip_string(p.src_ip, 4), "192.168.10.145");
    }

    #[test]
    fn parse_vlan() {
        let mut f = vec![0u8; 14 + 4 + 20 + 8];
        f[12..14].copy_from_slice(&ETH_VLAN.to_be_bytes());
        f[16..18].copy_from_slice(&ETH_IPV4.to_be_bytes());
        let off = 18;
        f[off] = 0x45;
        f[off + 2..off + 4].copy_from_slice(&28u16.to_be_bytes());
        f[off + 9] = 17;
        f[off + 12..off + 16].copy_from_slice(&[10, 0, 0, 1]);
        f[off + 16..off + 20].copy_from_slice(&[10, 0, 0, 2]);
        let l4 = off + 20;
        f[l4..l4 + 2].copy_from_slice(&1234u16.to_be_bytes());
        f[l4 + 2..l4 + 4].copy_from_slice(&443u16.to_be_bytes());
        let p = parse_frame(&f, Arc::from("br-lan"), SystemTime::now(), Instant::now(), false, true).unwrap();
        assert_eq!(p.family, 4);
    }

    #[test]
    fn multicast_detect() {
        assert!(is_multicast(ip4(239, 255, 255, 250), 4));
        assert!(!is_multicast(ip4(192, 168, 10, 145), 4));
        let mut v6 = [0u8; 16]; v6[0] = 0xff;
        assert!(is_multicast(v6, 6));
    }

    #[test]
    fn timezone_offset_parse() {
        assert_eq!(parse_tz_offset("CST-8"), Some(8 * 3600));
        assert_eq!(parse_tz_offset("UTC0"), Some(0));
        assert_eq!(parse_tz_offset("Asia/Shanghai"), Some(8 * 3600));
        assert_eq!(parse_tz_offset("EST5"), Some(-5 * 3600));
        assert_eq!(parse_tz_offset("bogus"), None);
    }
}
