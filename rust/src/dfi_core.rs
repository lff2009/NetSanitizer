// NetSanitizer P1 DFI Rust core.
//
// 该模块只处理 P0 流快照，不抓包、不修改 nft/iptables。字段、打分和
// 输出格式尽量与 Go 版 internal/dfi + cmd/netsanitizer-dfi 对齐。

use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::fs;
use std::io::{BufRead, BufReader, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// time

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ts {
    pub ms: i64,
}

impl Ts {
    pub fn now() -> Self {
        let d = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        Self { ms: d.as_millis() as i64 }
    }
    pub fn zero(&self) -> bool { self.ms == 0 }
    pub fn add_ms(&self, n: i64) -> Self { Self { ms: self.ms.saturating_add(n) } }
    pub fn add_secs(&self, n: i64) -> Self { self.add_ms(n * 1000) }
    pub fn sub(&self, other: &Ts) -> i64 { self.ms.saturating_sub(other.ms) }
    pub fn rfc3339(&self) -> String { format_rfc3339(self.ms) }
}

pub fn parse_rfc3339(s: &str) -> Option<Ts> {
    let s = s.trim();
    if s.is_empty() { return None; }
    if let Ok(n) = s.parse::<i64>() {
        // 允许内部调试直接传 epoch 秒
        return Some(Ts { ms: n.saturating_mul(1000) });
    }
    let bytes = s.as_bytes();
    if bytes.len() < 19 { return None; }
    let year: i64 = s.get(0..4)?.parse().ok()?;
    let month: i64 = s.get(5..7)?.parse().ok()?;
    let day: i64 = s.get(8..10)?.parse().ok()?;
    let hour: i64 = s.get(11..13)?.parse().ok()?;
    let min: i64 = s.get(14..16)?.parse().ok()?;
    let sec: i64 = s.get(17..19)?.parse().ok()?;
    let mut idx = 19;
    let mut frac_ms: i64 = 0;
    if idx < bytes.len() && bytes[idx] == b'.' {
        idx += 1;
        let start = idx;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() { idx += 1; }
        let digits = &s[start..idx];
        let mut take = digits;
        if take.len() > 3 { take = &take[..3]; }
        let mut v: i64 = take.parse().ok()?;
        for _ in take.len()..3 { v *= 10; }
        frac_ms = v;
    }
    let tz = if idx >= bytes.len() {
        0
    } else if bytes[idx] == b'Z' || bytes[idx] == b'z' {
        0
    } else if idx + 6 <= bytes.len() && (bytes[idx] == b'+' || bytes[idx] == b'-') {
        let sign = if bytes[idx] == b'-' { -1 } else { 1 };
        let h: i64 = s.get(idx + 1..idx + 3)?.parse().ok()?;
        let m: i64 = s.get(idx + 4..idx + 6)?.parse().ok()?;
        sign * (h * 3600 + m * 60)
    } else {
        0
    };
    let days = days_from_civil(year, month, day);
    let secs = days * 86400 + hour * 3600 + min * 60 + sec - tz;
    Some(Ts { ms: secs * 1000 + frac_ms })
}

fn format_rfc3339(ms: i64) -> String {
    let total_secs = if ms < 0 { ms - 999 } else { ms } / 1000;
    let frac = if ms < 0 { (ms % 1000 + 1000) % 1000 } else { ms % 1000 };
    let off = local_offset_seconds();
    let local = total_secs.saturating_add(off);
    let days = if local < 0 { (local - 86399) / 86400 } else { local / 86400 };
    let sod = local - days * 86400;
    let (y, m, d) = civil_from_days(days);
    let hh = sod / 3600;
    let mm = (sod % 3600) / 60;
    let ss = sod % 60;
    let mut out = String::with_capacity(29);
    let _ = write!(out, "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}", y, m, d, hh, mm, ss, frac);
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
    if bytes[i] == b'-' || bytes[i] == b'+' { i += 1; }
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

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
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
// P0 flow record

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct TcpFlags {
    #[serde(default)] pub syn: u64,
    #[serde(default)] pub fin: u64,
    #[serde(default)] pub rst: u64,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct PacketSample {
    #[serde(default)] pub dir: String,
    #[serde(default)] pub len: u64,
    #[serde(default)] pub offset_ms: i64,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct FlowRecord {
    #[serde(default)] pub id: String,
    #[serde(default)] pub state: String,
    #[serde(default)] pub iface: String,
    #[serde(default)] pub client: String,
    #[serde(default)] pub client_port: u16,
    #[serde(default)] pub server: String,
    #[serde(default)] pub server_port: u16,
    #[serde(default)] pub proto: String,
    /// P0 从 TCP/443 TLS ClientHello 解析出的 SNI；DNS map 缺失时的关键回退。
    #[serde(default)] pub sni: String,
    #[serde(default)] pub first_seen: String,
    #[serde(default)] pub last_seen: String,
    #[serde(default)] pub duration_ms: i64,
    #[serde(default)] pub packets: u64,
    #[serde(default)] pub bytes: u64,
    #[serde(default)] pub up_packets: u64,
    #[serde(default)] pub down_packets: u64,
    #[serde(default)] pub up_bytes: u64,
    #[serde(default)] pub down_bytes: u64,
    #[serde(default)] pub pkt_len_bins: [u64; 8],
    #[serde(default)] pub iat_bins: [u64; 8],
    #[serde(default)] pub bursts: u64,
    #[serde(default)] pub dir_switches: u64,
    #[serde(default)] pub max_gap_ms: i64,
    #[serde(default)] pub tcp_flags: TcpFlags,
    #[serde(default)] pub first_packets: Vec<PacketSample>,
}

impl FlowRecord {
    pub fn first_seen_ts(&self) -> Ts { parse_rfc3339(&self.first_seen).unwrap_or_default() }
    pub fn last_seen_ts(&self) -> Ts { parse_rfc3339(&self.last_seen).unwrap_or_default() }
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct FlowSnapshotIn {
    #[serde(default)] pub generated_at: String,
    #[serde(default)] pub flows: Vec<FlowRecord>,
}

// ---------------------------------------------------------------------------
// features + heuristic scoring

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct Features {
    pub duration_ms: i64,
    pub packets: u64,
    pub bytes: u64,
    pub up_packets: u64,
    pub down_packets: u64,
    pub up_bytes: u64,
    pub down_bytes: u64,
    pub down_ratio: f64,
    pub avg_packet: f64,
    pub avg_up_packet: f64,
    pub avg_down_packet: f64,
    pub bytes_per_sec: f64,
    pub down_bytes_per_sec: f64,
    pub pkt_len_bins: [u64; 8],
    pub iat_bins: [u64; 8],
    pub bursts: u64,
    pub dir_changes: u64,
    pub max_gap_ms: i64,
    pub syn: u64,
    pub fin: u64,
    pub rst: u64,
    pub small_pkt_ratio: f64,
    pub large_pkt_ratio: f64,
    pub tiny_pkt_ratio: f64,
    pub down_large_pct: f64,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct ResultScore {
    pub score: i32,
    pub class: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct Scored {
    pub id: String,
    pub client: String,
    pub client_port: u16,
    pub server: String,
    pub server_port: u16,
    pub proto: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub host: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub sni: String,
    pub first_seen: String,
    pub last_seen: String,
    pub duration_ms: i64,
    pub packets: u64,
    pub bytes: u64,
    pub up_bytes: u64,
    pub down_bytes: u64,
    pub score: i32,
    pub class: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<String>,
    pub features: Features,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub label: String,
    pub model_prob: f64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub verdict: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct SnapshotOut {
    pub generated_at: String,
    pub source_updated_at: String,
    pub mode: String,
    pub total_flows: usize,
    pub suspicious: usize,
    pub blocked: usize,
    pub min_score: i32,
    pub model_samples: u64,
    pub flows: Vec<Scored>,
    pub association_candidates: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub associations: Vec<Association>,
    pub assoc_blocked: usize,
}

fn ratio(n: u64, d: u64) -> f64 { if d == 0 { 0.0 } else { n as f64 / d as f64 } }
fn pct(n: u64, d: u64) -> f64 { if d == 0 { 0.0 } else { n as f64 * 100.0 / d as f64 } }

pub fn analyze(r: &FlowRecord) -> (ResultScore, Features) {
    let mut f = Features {
        duration_ms: r.duration_ms,
        packets: r.packets,
        bytes: r.bytes,
        up_packets: r.up_packets,
        down_packets: r.down_packets,
        up_bytes: r.up_bytes,
        down_bytes: r.down_bytes,
        pkt_len_bins: r.pkt_len_bins,
        iat_bins: r.iat_bins,
        bursts: r.bursts,
        dir_changes: r.dir_switches,
        max_gap_ms: r.max_gap_ms,
        syn: r.tcp_flags.syn,
        fin: r.tcp_flags.fin,
        rst: r.tcp_flags.rst,
        ..Default::default()
    };
    f.down_ratio = ratio(r.down_bytes, r.bytes);
    if r.duration_ms > 0 {
        f.bytes_per_sec = r.bytes as f64 * 1000.0 / r.duration_ms as f64;
        f.down_bytes_per_sec = r.down_bytes as f64 * 1000.0 / r.duration_ms as f64;
    }
    f.avg_packet = ratio(r.bytes, r.packets);
    f.avg_up_packet = ratio(r.up_bytes, r.up_packets);
    f.avg_down_packet = ratio(r.down_bytes, r.down_packets);

    let mut small = 0u64;
    let mut large = 0u64;
    let mut tiny = 0u64;
    for (i, n) in r.pkt_len_bins.iter().enumerate() {
        if i <= 2 { tiny += *n; small += *n; }
        else if i <= 4 { small += *n; }
        else { large += *n; }
    }
    f.small_pkt_ratio = ratio(small, r.packets);
    f.large_pkt_ratio = ratio(large, r.packets);
    f.tiny_pkt_ratio = ratio(tiny, r.packets);
    f.down_large_pct = pct(r.down_bytes, r.bytes);

    let mut score: i32 = 0;
    let mut reasons: Vec<String> = Vec::with_capacity(8);
    let mut add = |n: i32, why: &str| {
        score += n;
        if n > 0 { reasons.push(why.to_string()); }
    };

    if r.proto == "udp" && r.server_port == 443 { add(18, "UDP/443（QUIC 视频候选）"); }
    if f.down_ratio >= 0.85 && r.bytes >= 4096 { add(18, "下行占比≥85% 且 ≥4KB"); }
    else if f.down_ratio >= 0.70 { add(8, "下行占比≥70%"); }
    if f.avg_down_packet >= 700.0 { add(8, "下行平均包≥700B"); }
    if f.large_pkt_ratio >= 0.5 { add(10, "大包占比≥50%"); }
    if r.bursts >= 2 { add(8, "存在≥2 个突发"); }
    if r.bursts >= 4 { add(4, "突发密集"); }
    if r.duration_ms >= 2000 && r.duration_ms <= 60000 { add(8, "持续 2–60 秒"); }
    if r.bytes >= 4096 && r.bytes <= 200 * 1024 { add(8, "4KB–200KB 视频分片量级"); }
    if r.iat_bins[5] + r.iat_bins[6] >= 2 { add(10, "0.5–2 秒到达间隔"); }
    if r.up_bytes > 0 && f.down_ratio >= 0.9 { add(8, "上行占比<10%"); }
    if r.dir_switches <= 3 { add(5, "方向切换少"); }
    if r.proto == "tcp" && r.tcp_flags.syn > 0 { add(3, "TCP 建连完整"); }

    if r.bytes < 1024 { add(-15, "有效载荷过小"); }
    if r.packets < 4 { add(-10, "包数过少"); }
    if f.avg_packet > 0.0 && f.avg_packet < 300.0 { add(-8, "平均包<300B，偏交互"); }
    if r.duration_ms > 120000 { add(-8, "持续>120 秒，偏长连接"); }
    if r.bytes > 2 * 1024 * 1024 { add(-10, ">2MB，偏批量下载"); }

    let mut class = "interactive".to_string();
    if r.proto == "udp" && r.server_port == 443 && r.down_bytes >= 4096 && f.down_ratio >= 0.8 && f.avg_down_packet >= 600.0 {
        class = "quic-video".to_string();
        add(10, "分类：QUIC 视频段");
    } else if r.proto == "tcp" && r.server_port == 443 && r.bytes >= 32 * 1024 && r.duration_ms >= 2000 && f.down_ratio >= 0.7 {
        class = "video-stream".to_string();
        add(10, "分类：TCP 视频流");
    } else if r.bytes >= 5 * 1024 * 1024 {
        class = "bulk".to_string();
    } else if r.bursts >= 2 && r.bytes < 32 * 1024 {
        class = "web-burst".to_string();
    } else if r.bytes >= 1024 && r.bytes <= 64 * 1024 && r.duration_ms < 5000 && f.avg_packet < 600.0 {
        class = "ad-tracker".to_string();
        add(4, "分类：短连接信标");
    }
    score = score.clamp(0, 100);
    (ResultScore { score, class, reasons }, f)
}

pub fn round(v: f64) -> f64 { (v * 100.0).round() / 100.0 }

pub fn score_record(r: &FlowRecord) -> Scored {
    let (res, mut feat) = analyze(r);
    feat.down_ratio = round(feat.down_ratio);
    feat.avg_packet = round(feat.avg_packet);
    feat.avg_up_packet = round(feat.avg_up_packet);
    feat.avg_down_packet = round(feat.avg_down_packet);
    feat.bytes_per_sec = round(feat.bytes_per_sec);
    feat.down_bytes_per_sec = round(feat.down_bytes_per_sec);
    feat.small_pkt_ratio = round(feat.small_pkt_ratio);
    feat.large_pkt_ratio = round(feat.large_pkt_ratio);
    feat.tiny_pkt_ratio = round(feat.tiny_pkt_ratio);
    feat.down_large_pct = round(feat.down_large_pct);
    Scored {
        id: r.id.clone(), client: r.client.clone(), client_port: r.client_port,
        server: r.server.clone(), server_port: r.server_port, proto: r.proto.clone(),
        host: String::new(), sni: r.sni.clone(), first_seen: r.first_seen.clone(), last_seen: r.last_seen.clone(),
        duration_ms: r.duration_ms, packets: r.packets, bytes: r.bytes,
        up_bytes: r.up_bytes, down_bytes: r.down_bytes,
        score: res.score, class: res.class, reasons: res.reasons, features: feat,
        label: String::new(), model_prob: 0.0, verdict: String::new(),
    }
}

pub fn rank(items: &mut [Scored]) {
    items.sort_by(|a, b| {
        if a.score != b.score { return b.score.cmp(&a.score); }
        if a.down_bytes != b.down_bytes { return b.down_bytes.cmp(&a.down_bytes); }
        b.duration_ms.cmp(&a.duration_ms)
    });
}

// ---------------------------------------------------------------------------
// linear model

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct LinearModel {
    #[serde(default)] pub version: i64,
    #[serde(default)] pub bias: f64,
    #[serde(default)] pub weights: BTreeMap<String, f64>,
    #[serde(default)] pub samples: u64,
    #[serde(default)] pub positives: u64,
    #[serde(default)] pub negatives: u64,
    #[serde(default)] pub correct: u64,
    #[serde(default)] pub updated_at: String,
    #[serde(default)] pub last_loss: f64,
    #[serde(default, skip_serializing_if = "String::is_empty")] pub last_source: String,
}

impl Default for LinearModel {
    fn default() -> Self { prior_model() }
}

pub fn prior_model() -> LinearModel {
    let mut weights = BTreeMap::new();
    for (k, v) in [
        ("b:udp443", 1.8), ("b:tcp443", 0.55), ("b:tcp80", 0.25),
        ("n:down_ratio", 2.4), ("n:down_large", 1.2), ("n:avg_down", 1.0),
        ("n:bytes_mid", 0.8), ("n:bursts", 0.8), ("n:iat_slow", 0.7),
        ("n:tiny", -1.0), ("n:avg_packet_low", -0.8), ("n:bytes_huge", -0.7),
        ("n:duration_long", -0.5), ("n:packets_low", -1.0),
    ] { weights.insert(k.to_string(), v); }
    LinearModel { version: 1, bias: -4.6, weights, samples: 0, positives: 0, negatives: 0, correct: 0, updated_at: "0001-01-01T00:00:00Z".into(), last_loss: 0.0, last_source: String::new() }
}

impl LinearModel {
    pub fn load(path: &str) -> (Self, Option<String>) {
        if path.is_empty() { return (prior_model(), None); }
        match fs::read(path) {
            Ok(b) => {
                let val: serde_json::Value = match serde_json::from_slice(&b) {
                    Ok(v) => v,
                    Err(e) => return (prior_model(), Some(format!("parse {}: {}", path, e))),
                };
                let mut m: LinearModel = match serde_json::from_value(val.clone()) {
                    Ok(m) => m,
                    Err(e) => return (prior_model(), Some(format!("parse {}: {}", path, e))),
                };
                // Go 版先放 PriorModel 再 Unmarshal；缺失的 weights 字段保留先验。
                if val.get("weights").is_none() {
                    m.weights = prior_model().weights;
                }
                (m, None)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (prior_model(), None),
            Err(e) => (prior_model(), Some(e.to_string())),
        }
    }

    pub fn save(&mut self, path: &str) -> Result<(), String> {
        if path.is_empty() { return Ok(()); }
        self.updated_at = Ts::now().rfc3339();
        let b = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        if let Some(dir) = Path::new(path).parent() {
            fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        let tmp = format!("{}.tmp", path);
        fs::write(&tmp, b).map_err(|e| e.to_string())?;
        fs::rename(&tmp, path).map_err(|e| e.to_string())
    }

    pub fn accuracy(&self) -> f64 {
        if self.samples == 0 { 0.0 } else { self.correct as f64 * 100.0 / self.samples as f64 }
    }

    pub fn ready(&self, min_samples: u64, min_positives: u64) -> bool {
        let ms = if min_samples == 0 { 200 } else { min_samples };
        let mp = if min_positives == 0 { 30 } else { min_positives };
        self.samples >= ms && self.positives >= mp
    }

    pub fn probability(&self, x: &HashMap<String, f64>) -> f64 {
        let mut z = self.bias;
        for (name, w) in &self.weights {
            let v = x.get(name).copied().unwrap_or(0.0);
            if v == 0.0 || *w == 0.0 { continue; }
            z += w * v;
        }
        sigmoid(z)
    }

    pub fn train_weighted(&mut self, x: &HashMap<String, f64>, label: i32, source: &str, mut lr: f64, mut sample_weight: f64) {
        if lr <= 0.0 { lr = 0.08; }
        if self.samples > 0 { lr /= 1.0 + self.samples as f64 / 800.0; }
        if sample_weight <= 0.0 { sample_weight = 1.0; }
        let p = self.probability(x);
        let y = if label > 0 { 1.0 } else { 0.0 };
        let err = y - p;
        let mut weight = sample_weight;
        if label > 0 {
            let ratio = (self.negatives + 1) as f64 / (self.positives + 1) as f64;
            weight *= ratio.clamp(1.0, 8.0);
        }
        self.bias += lr * weight * err;
        for (name, v) in x {
            if *v == 0.0 { continue; }
            let w = self.weights.get(name).copied().unwrap_or(0.0);
            self.weights.insert(name.clone(), w + lr * weight * (err * v - 0.0005 * w));
        }
        self.samples += 1;
        if label > 0 { self.positives += 1; } else { self.negatives += 1; }
        if (p >= 0.5) == (label > 0) { self.correct += 1; }
        self.last_loss = err.abs();
        self.last_source = source.to_string();
    }
}

fn sigmoid(z: f64) -> f64 {
    if z < -18.0 { 0.0 } else if z > 18.0 { 1.0 } else { 1.0 / (1.0 + (-z).exp()) }
}

pub fn model_features(f: &Features, r: &FlowRecord) -> HashMap<String, f64> {
    let mut x = HashMap::with_capacity(40);
    x.insert("b:udp443".into(), 0.0);
    x.insert("b:tcp443".into(), 0.0);
    x.insert("b:tcp80".into(), 0.0);
    if r.proto == "udp" && r.server_port == 443 { x.insert("b:udp443".into(), 1.0); }
    if r.proto == "tcp" && r.server_port == 443 { x.insert("b:tcp443".into(), 1.0); }
    if r.proto == "tcp" && r.server_port == 80 { x.insert("b:tcp80".into(), 1.0); }
    x.insert("n:down_ratio".into(), clamp01(f.down_ratio));
    x.insert("n:down_large".into(), clamp01(f.large_pkt_ratio));
    x.insert("n:tiny".into(), clamp01(f.tiny_pkt_ratio));
    x.insert("n:avg_down".into(), clamp01(f.avg_down_packet.ln_1p() / 8.0));
    x.insert("n:avg_packet_low".into(), if f.avg_packet > 0.0 && f.avg_packet < 300.0 { 1.0 } else { 0.0 });
    x.insert("n:bytes_mid".into(), if f.bytes >= 4096 && f.bytes <= 300 * 1024 { 1.0 } else { 0.0 });
    x.insert("n:bytes_huge".into(), if f.bytes > 2 * 1024 * 1024 { 1.0 } else { 0.0 });
    x.insert("n:duration_long".into(), if f.duration_ms > 120000 { 1.0 } else { 0.0 });
    x.insert("n:packets_low".into(), if f.packets < 4 { 1.0 } else { 0.0 });
    x.insert("n:bursts".into(), clamp01((f.bursts as f64).ln_1p() / 3.0));
    x.insert("n:iat_slow".into(), clamp01((f.iat_bins[5] + f.iat_bins[6] + f.iat_bins[7]) as f64 / f.packets.max(1) as f64));
    x.insert("n:down_pkt_ratio".into(), clamp01(f.down_packets as f64 / f.packets.max(1) as f64));
    x.insert("n:dir_switch_rate".into(), clamp01(f.dir_changes as f64 / f.packets.max(1) as f64));
    x.insert("n:max_gap".into(), clamp01((f.max_gap_ms as f64).ln_1p() / 10.0));
    x.insert("n:down_bps".into(), clamp01(f.down_bytes_per_sec.ln_1p() / 20.0));
    x.insert("n:avg_up".into(), clamp01(f.avg_up_packet.ln_1p() / 8.0));
    x.insert("n:small_ratio".into(), clamp01(f.small_pkt_ratio));
    x.insert("n:pkt_len_entropy".into(), clamp01(entropy_bins(&f.pkt_len_bins) / 3.0));
    x.insert("n:iat_entropy".into(), clamp01(entropy_bins(&f.iat_bins) / 3.0));
    x.insert("n:syn_ratio".into(), clamp01(f.syn as f64 / f.packets.max(1) as f64));
    x.insert("n:fin_ratio".into(), clamp01(f.fin as f64 / f.packets.max(1) as f64));
    x.insert("n:rst_ratio".into(), clamp01(f.rst as f64 / f.packets.max(1) as f64));
    x.insert("n:down_burst".into(), clamp01(f.down_ratio) * clamp01(f.bursts as f64 / 4.0));
    if f.duration_ms > 0 {
        x.insert("n:burst_rate".into(), clamp01(f.bursts as f64 / (f.duration_ms as f64 / 1000.0)));
    }
    let (first_down, first_up, first_span, first_down_pkts, first_burst) = first_packet_stats(r);
    let total = first_down + first_up;
    if total > 0.0 {
        x.insert("n:first_down".into(), clamp01(first_down / total));
        x.insert("n:first_up".into(), clamp01(first_up / total));
    }
    x.insert("n:first_down_pkts".into(), clamp01(first_down_pkts / 16.0));
    x.insert("n:first_span".into(), clamp01(first_span.ln_1p() / 10.0));
    if first_down > 0.0 { x.insert("n:first_burst".into(), clamp01(first_burst / first_down)); }
    x
}

fn entropy_bins(bins: &[u64; 8]) -> f64 {
    let total: u64 = bins.iter().sum();
    if total == 0 { return 0.0; }
    let mut h = 0.0;
    for v in bins {
        if *v == 0 { continue; }
        let p = *v as f64 / total as f64;
        h -= p * p.log2();
    }
    h
}

fn first_packet_stats(r: &FlowRecord) -> (f64, f64, f64, f64, f64) {
    if r.first_packets.is_empty() { return (0.0, 0.0, 0.0, 0.0, 0.0); }
    let mut start = r.first_packets[0].offset_ms;
    let mut last = start;
    let mut down = 0.0;
    let mut up = 0.0;
    let mut down_pkts = 0.0;
    for p in &r.first_packets {
        start = start.min(p.offset_ms);
        last = last.max(p.offset_ms);
        if p.dir == "down" { down += p.len as f64; down_pkts += 1.0; } else { up += p.len as f64; }
    }
    let span = (last - start) as f64;
    let mut cur = 0.0;
    let mut max_burst = 0.0;
    for p in &r.first_packets {
        if p.dir == "down" {
            cur += p.len as f64;
            if cur > max_burst { max_burst = cur; }
        } else { cur = 0.0; }
    }
    (down, up, span, down_pkts, max_burst)
}

fn clamp01(v: f64) -> f64 { v.clamp(0.0, 1.0) }

// ---------------------------------------------------------------------------
// per-host window features

#[derive(Clone, Debug, Default)]
struct HostWindow {
    flows: HashMap<String, Ts>,
    clients: HashMap<String, Ts>,
    ips: HashMap<String, Ts>,
    last: Ts,
}

#[derive(Clone, Debug, Default)]
pub struct HostStats { pub flows: u64, pub clients: u64, pub ips: u64 }

pub struct HostContext {
    window: i64,
    max_hosts: usize,
    hosts: HashMap<String, HostWindow>,
    last_trim: Ts,
}

impl HostContext {
    pub fn new(window_secs: i64, max_hosts: usize) -> Self {
        Self { window: if window_secs <= 0 { 60_000 } else { window_secs * 1000 }, max_hosts: if max_hosts <= 0 { 2048 } else { max_hosts }, hosts: HashMap::new(), last_trim: Ts::default() }
    }

    pub fn observe(&mut self, host: &str, client: &str, ip: &str, id: &str, now: Ts) -> HostStats {
        if host.is_empty() { return HostStats::default(); }
        if self.last_trim.zero() || now.sub(&self.last_trim) >= self.window || self.hosts.len() > self.max_hosts {
            self.trim(now); self.last_trim = now;
        }
        if !self.hosts.contains_key(host) && self.hosts.len() >= self.max_hosts { self.evict_oldest(); }
        let st = self.hosts.entry(host.to_string()).or_default();
        let key = if id.is_empty() { format!("{}|{}", client, ip) } else { id.to_string() };
        st.flows.insert(key, now);
        if !client.is_empty() { st.clients.insert(client.to_string(), now); }
        if !ip.is_empty() { st.ips.insert(ip.to_string(), now); }
        st.last = now;
        Self::trim_host(st, now, self.window);
        HostStats { flows: st.flows.len() as u64, clients: st.clients.len() as u64, ips: st.ips.len() as u64 }
    }

    fn trim(&mut self, now: Ts) {
        let cutoff = now.add_ms(-self.window);
        self.hosts.retain(|_, st| st.last >= cutoff);
        let hosts = &mut self.hosts;
        let window = self.window;
        for st in hosts.values_mut() { Self::trim_host(st, now, window); }
    }

    fn trim_host(st: &mut HostWindow, now: Ts, window: i64) {
        let cutoff = now.add_ms(-window);
        // HostContext 的 window 可能不是 60s，调用处用字段；这里在 trim 中会被覆盖为精确 cutoff。
        st.flows.retain(|_, t| *t >= cutoff);
        st.clients.retain(|_, t| *t >= cutoff);
        st.ips.retain(|_, t| *t >= cutoff);
    }

    fn evict_oldest(&mut self) {
        if let Some((k, _)) = self.hosts.iter().min_by_key(|(_, v)| v.last.ms) {
            let k = k.clone(); self.hosts.remove(&k);
        }
    }
}

pub fn add_host_features(x: &mut HashMap<String, f64>, s: HostStats) {
    x.insert("h:flows".into(), clamp01((s.flows as f64).ln_1p() / 4.0));
    x.insert("h:clients".into(), clamp01((s.clients as f64).ln_1p() / 3.0));
    x.insert("h:ips".into(), clamp01((s.ips as f64).ln_1p() / 3.0));
    if s.flows >= 2 { x.insert("h:repeat".into(), 1.0); }
}

// ---------------------------------------------------------------------------
// video association

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct AssocMember {
    pub id: String,
    pub role: String,
    #[serde(skip_serializing_if = "String::is_empty")] pub host: String,
    #[serde(skip_serializing_if = "String::is_empty")] pub server: String,
    pub bytes: u64,
    pub down_bytes: u64,
    pub duration_ms: i64,
    pub down_bytes_per_sec: f64,
    pub max_gap_ms: i64,
    #[serde(skip_serializing_if = "is_zero_i32")] pub score: i32,
}

fn is_zero_i32(v: &i32) -> bool { *v == 0 }

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct Association {
    pub id: String,
    pub client: String,
    pub server: String,
    pub server_port: u16,
    pub proto: String,
    #[serde(skip_serializing_if = "String::is_empty")] pub scope: String,
    pub candidate_id: String,
    #[serde(skip_serializing_if = "String::is_empty")] pub candidate_host: String,
    pub content_id: String,
    #[serde(skip_serializing_if = "String::is_empty")] pub content_host: String,
    #[serde(skip_serializing_if = "String::is_empty")] pub content_server: String,
    pub candidate_bytes: u64,
    pub content_bytes: u64,
    pub volume_ratio: f64,
    pub burst_ratio: f64,
    pub gap_ms: i64,
    pub score: i32,
    pub confidence: i32,
    #[serde(skip_serializing_if = "Vec::is_empty")] pub reasons: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")] pub members: Vec<AssocMember>,
    pub first_seen: String,
    pub last_seen: String,
}

#[derive(Clone, Debug)]
struct AssocFlow { rec: FlowRecord, host: String, blocked: bool, seen: Ts }

pub struct Associator {
    window: i64,
    max: usize,
    flows: HashMap<String, AssocFlow>,
}

impl Associator {
    pub fn new(window_secs: i64, max: usize) -> Self {
        Self { window: if window_secs <= 0 { 60_000 } else { window_secs * 1000 }, max: if max <= 0 { 2000 } else { max }, flows: HashMap::new() }
    }

    pub fn len(&self) -> usize { self.flows.len() }

    pub fn observe(&mut self, rec: &FlowRecord, host: &str, blocked: bool, now: Ts) {
        if rec.id.is_empty() || rec.client.is_empty() || rec.server.is_empty() { return; }
        if rec.server_port != 443 || (rec.proto != "tcp" && rec.proto != "udp") { return; }
        if rec.bytes < 2048 || rec.down_bytes < 1024 || rec.packets < 3 { return; }
        if let Some(old) = self.flows.get(&rec.id) {
            if old.rec.last_seen_ts() > rec.last_seen_ts() && old.rec.bytes >= rec.bytes { return; }
        }
        self.flows.insert(rec.id.clone(), AssocFlow { rec: rec.clone(), host: host.to_string(), blocked, seen: now });
        if self.flows.len() > self.max { self.trim(now); }
    }

    fn trim(&mut self, now: Ts) {
        let cutoff = now.add_ms(-self.window);
        self.flows.retain(|_, f| !(f.rec.last_seen_ts() < cutoff || f.seen < cutoff));
        if self.flows.len() <= self.max { return; }
        let mut items: Vec<(String, Ts)> = self.flows.iter().map(|(k, f)| (k.clone(), f.seen)).collect();
        items.sort_by(|a, b| b.1.cmp(&a.1));
        for (k, _) in items.into_iter().skip(self.max) { self.flows.remove(&k); }
    }

    pub fn snapshot(&mut self, now: Ts) -> Vec<Association> {
        self.trim(now);
        let mut groups: HashMap<String, Vec<&AssocFlow>> = HashMap::new();
        for f in self.flows.values() {
            if !assoc_video_shape(&f.rec, false) { continue; }
            let k = format!("{}|{}|{}", f.rec.client, f.rec.server_port, f.rec.proto);
            groups.entry(k).or_default().push(f);
        }
        let mut out = Vec::new();
        for (k, list) in groups {
            if list.len() < 2 { continue; }
            let content = match dominant_flow(&list) { Some(c) => c, None => continue };
            if !assoc_video_shape(&content.rec, true) { continue; }
            let mut best: Option<Association> = None;
            for cand in &list {
                let cand: &AssocFlow = *cand;
                if std::ptr::eq(cand, content) || cand.blocked { continue; }
                if !assoc_video_shape(&cand.rec, false) { continue; }
                if cand.rec.down_bytes >= content.rec.down_bytes * 8 / 10 { continue; }
                if let Some(a) = score_association(&k, content, cand, &list) {
                    if best.as_ref().map_or(true, |b| a.score > b.score) { best = Some(a); }
                }
            }
            if let Some(b) = best { if b.score >= 55 { out.push(b); } }
        }
        out.sort_by(|a, b| if a.score != b.score { b.score.cmp(&a.score) } else { b.candidate_bytes.cmp(&a.candidate_bytes) });
        out
    }
}

fn dominant_flow<'a>(list: &[&'a AssocFlow]) -> Option<&'a AssocFlow> {
    let mut best: Option<&AssocFlow> = None;
    for f in list {
        if best.is_none() || f.rec.down_bytes > best.unwrap().rec.down_bytes ||
            (f.rec.down_bytes == best.unwrap().rec.down_bytes && f.rec.duration_ms > best.unwrap().rec.duration_ms) {
            best = Some(f);
        }
    }
    best
}

fn assoc_video_shape(r: &FlowRecord, dominant: bool) -> bool {
    if r.server_port != 443 || (r.proto != "tcp" && r.proto != "udp") { return false; }
    if r.down_bytes < 4096 || r.duration_ms < 300 || r.packets < 3 { return false; }
    if r.bytes == 0 || (r.down_bytes as f64) / (r.bytes as f64) < 0.72 { return false; }
    let avg_down = r.down_bytes as f64 / r.down_packets.max(1) as f64;
    if avg_down < 450.0 { return false; }
    if dominant && (r.down_bytes < 32 * 1024 || r.duration_ms < 1500) { return false; }
    true
}

fn score_association(group: &str, content: &AssocFlow, cand: &AssocFlow, list: &[&AssocFlow]) -> Option<Association> {
    let volume = cand.rec.down_bytes as f64 / content.rec.down_bytes.max(1) as f64;
    let cbps = down_bps(&cand.rec);
    let dbps = down_bps(&content.rec);
    let burst = if dbps > 0.0 { cbps / dbps } else { 0.0 };
    let gap = cand.rec.max_gap_ms;
    let slow = slow_gap_ratio(&cand.rec);
    let mut scope = "same-ip";
    if cand.rec.server != content.rec.server {
        scope = "cross-ip";
        if overlap_score(&content.rec, &cand.rec) == 0.0 { return None; }
    }
    let vol_score = 30.0 * clamp01((0.75 - volume) / 0.65);
    let burst_score = 25.0 * clamp01((burst - 1.0) / 2.5);
    let gap_score = 20.0 * clamp01(gap as f64 / 3000.0).max(clamp01(slow * 1.5));
    let time_score = overlap_score(&content.rec, &cand.rec);
    let shape_score = if cand.rec.down_bytes as f64 / cand.rec.bytes.max(1) as f64 >= 0.85 { 10.0 } else { 5.0 };
    let (pos_score, pos_reason) = position_score(&content.rec, &cand.rec);
    let score = (vol_score + burst_score + gap_score + time_score + shape_score + pos_score).round().clamp(0.0, 100.0) as i32;
    if score < 55 { return None; }
    let mut reasons = vec![
        format!("体量差 {:.2}x（候选 {:.1}KB / 主流量 {:.1}KB）", volume, cand.rec.down_bytes as f64 / 1024.0, content.rec.down_bytes as f64 / 1024.0),
        format!("突发下载 {:.2}x", burst),
    ];
    if gap > 0 { reasons.push(format!("播放间隙 {}ms", gap)); }
    else if slow > 0.0 { reasons.push(format!("慢间隙占比 {:.0}%", slow * 100.0)); }
    if time_score >= 10.0 { reasons.push("与主流量时间重叠".into()); }
    if !pos_reason.is_empty() { reasons.push(pos_reason); }
    if scope == "cross-ip" { reasons.push("跨 CDN IP 关联".into()); }
    let members = assoc_members(list, content, cand);
    let (first, last) = group_span(list);
    Some(Association {
        id: format!("{}#{}", group, cand.rec.id),
        client: cand.rec.client.clone(), server: cand.rec.server.clone(),
        server_port: cand.rec.server_port, proto: cand.rec.proto.clone(),
        scope: scope.to_string(), candidate_id: cand.rec.id.clone(), candidate_host: cand.host.clone(),
        content_id: content.rec.id.clone(), content_host: content.host.clone(),
        content_server: content.rec.server.clone(),
        candidate_bytes: cand.rec.down_bytes, content_bytes: content.rec.down_bytes,
        volume_ratio: round(volume), burst_ratio: round(burst), gap_ms: gap,
        score, confidence: score, reasons, members,
        first_seen: first.rfc3339(), last_seen: last.rfc3339(),
    })
}

fn position_score(content: &FlowRecord, cand: &FlowRecord) -> (f64, String) {
    let cf = content.first_seen_ts();
    let cl = content.last_seen_ts();
    let df = cand.first_seen_ts();
    let dl = cand.last_seen_ts();
    if df < cf {
        let gap = cf.sub(&dl);
        if gap >= 0 && gap <= 5000 { return (10.0, "紧邻内容前贴片".into()); }
        if gap >= 0 && gap <= 15000 { return (6.0, "内容前 15 秒内".into()); }
    }
    if df >= cf {
        let gap = df.sub(&cf);
        if gap <= 10000 { return (6.0, "内容开场后 10 秒内".into()); }
    }
    if df < cl && dl > cf { return (4.0, "与内容部分重叠".into()); }
    (0.0, String::new())
}

fn assoc_members(list: &[&AssocFlow], content: &AssocFlow, cand: &AssocFlow) -> Vec<AssocMember> {
    let mut all: Vec<&AssocFlow> = list.to_vec();
    all.sort_by(|a, b| b.rec.down_bytes.cmp(&a.rec.down_bytes));
    all.truncate(8);
    all.into_iter().map(|f| {
        let role = if std::ptr::eq(f, content) { "content" } else if std::ptr::eq(f, cand) { "candidate" } else { "other" };
        AssocMember {
            id: f.rec.id.clone(), role: role.to_string(), host: f.host.clone(), server: f.rec.server.clone(),
            bytes: f.rec.bytes, down_bytes: f.rec.down_bytes, duration_ms: f.rec.duration_ms,
            down_bytes_per_sec: round(down_bps(&f.rec)), max_gap_ms: f.rec.max_gap_ms,
            score: analyze(&f.rec).0.score,
        }
    }).collect()
}

fn group_span(list: &[&AssocFlow]) -> (Ts, Ts) {
    let mut first = Ts::default();
    let mut last = Ts::default();
    for f in list {
        let fs = f.rec.first_seen_ts();
        let ls = f.rec.last_seen_ts();
        if first.zero() || fs < first { first = fs; }
        if last.zero() || ls > last { last = ls; }
    }
    (first, last)
}

fn down_bps(r: &FlowRecord) -> f64 {
    if r.duration_ms <= 0 { 0.0 } else { r.down_bytes as f64 * 1000.0 / r.duration_ms as f64 }
}

fn slow_gap_ratio(r: &FlowRecord) -> f64 {
    let slow = r.iat_bins[5] + r.iat_bins[6] + r.iat_bins[7];
    slow as f64 / (r.packets.saturating_sub(1)).max(1) as f64
}

fn overlap_score(a: &FlowRecord, b: &FlowRecord) -> f64 {
    let mut start = a.first_seen_ts();
    if b.first_seen_ts() > start { start = b.first_seen_ts(); }
    let mut end = a.last_seen_ts();
    if b.last_seen_ts() < end { end = b.last_seen_ts(); }
    if end >= start { return 15.0; }
    let gap = (start.ms - end.ms).abs();
    if gap > 15000 { 0.0 } else { 15.0 * (1.0 - gap as f64 / 15000.0) }
}

pub fn unsafe_assoc_host(candidate: &str, content: &str) -> bool {
    let c = candidate.trim_end_matches('.').to_lowercase();
    let d = content.trim_end_matches('.').to_lowercase();
    if c.is_empty() || d.is_empty() || c == d { return true; }
    d.ends_with(&format!(".{}", c))
}

// ---------------------------------------------------------------------------
// holdout metrics

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct Metrics {
    pub samples: u64,
    pub positives: u64,
    pub negatives: u64,
    pub tp: u64, pub fp: u64, pub tn: u64, pub fn_: u64,
    pub threshold: f64,
    pub precision: f64, pub recall: f64, pub f1: f64, pub accuracy: f64, pub pr_auc: f64,
    #[serde(skip_serializing_if = "Option::is_none")] pub updated_at: Option<String>,
}

#[derive(Clone, Debug)]
struct HoldoutSample { host: String, source: String, label: i32, features: HashMap<String, f64> }

pub struct Holdout {
    ratio: usize,
    max: usize,
    by_id: HashMap<String, HoldoutSample>,
    order: VecDeque<String>,
    pos_order: VecDeque<String>,
    neg_order: VecDeque<String>,
}

impl Holdout {
    pub fn new(percent: usize, max: usize) -> Self {
        Self {
            ratio: if percent == 0 { 20 } else { percent.min(50) },
            max: if max == 0 { 4096 } else { max },
            by_id: HashMap::new(),
            order: VecDeque::new(),
            pos_order: VecDeque::new(),
            neg_order: VecDeque::new(),
        }
    }

    fn hash(key: &str) -> u64 {
        let mut h: u64 = 1469598103934665603;
        for b in key.as_bytes() { h ^= *b as u64; h = h.wrapping_mul(1099511628211); }
        h
    }

    fn is_holdout(&self, key: &str) -> bool {
        !key.is_empty() && (Self::hash(key) % 100) < self.ratio as u64
    }

    fn positive_count(&self) -> usize {
        self.by_id.values().filter(|s| s.label > 0).count()
    }

    /// 冷启动正样本保底：被阻断域名还没有足够多不同 host 时，正样本全量收进
    /// holdout，避免 holdout 里只有个位数正例；攒到 64 个正例后自动关闭，
    /// 后续仍按 host 做分组切分。
    fn positive_floor(&self) -> usize { (self.max / 64).max(8).min(64) }

    fn evict_one(&mut self) {
        // 先淘汰最老的负样本；正样本稀少，不能被 4k 负样本 FIFO 挤掉。
        while let Some(k) = self.neg_order.pop_front() {
            if let Some(s) = self.by_id.get(&k) {
                if s.label <= 0 { self.by_id.remove(&k); return; }
            }
        }
        while let Some(k) = self.pos_order.pop_front() {
            if self.by_id.remove(&k).is_some() { return; }
        }
        if let Some(k) = self.order.pop_front() { self.by_id.remove(&k); }
    }

    pub fn observe(&mut self, split_key: &str, sample_key: &str, host: &str, x: &HashMap<String, f64>, label: i32, source: &str, _now: Ts) -> bool {
        let key = if sample_key.is_empty() { split_key } else { sample_key };
        let selected = self.is_holdout(split_key)
            || (label > 0 && self.positive_count() < self.positive_floor());
        if !selected { return false; }
        if let Some(old) = self.by_id.get_mut(key) {
            old.host = host.to_string(); old.source = source.to_string(); old.label = label; old.features = x.clone();
            return true;
        }
        while self.by_id.len() >= self.max { self.evict_one(); }
        self.by_id.insert(key.to_string(), HoldoutSample { host: host.to_string(), source: source.to_string(), label, features: x.clone() });
        if label > 0 { self.pos_order.push_back(key.to_string()); } else { self.neg_order.push_back(key.to_string()); }
        self.order.push_back(key.to_string());
        true
    }

    pub fn evaluate(&self, m: &LinearModel, threshold: f64) -> Metrics {
        let mut out = Metrics { threshold, updated_at: Some(Ts::now().rfc3339()), ..Default::default() };
        if self.by_id.is_empty() { return out; }
        let mut rows: Vec<(f64, i32)> = Vec::with_capacity(self.by_id.len());
        for s in self.by_id.values() {
            let p = m.probability(&s.features);
            rows.push((p, s.label));
            out.samples += 1;
            if s.label > 0 { out.positives += 1; } else { out.negatives += 1; }
            if p >= threshold {
                if s.label > 0 { out.tp += 1; } else { out.fp += 1; }
            } else if s.label > 0 { out.fn_ += 1; } else { out.tn += 1; }
        }
        if out.positives > 0 { out.recall = out.tp as f64 / out.positives as f64; }
        if out.tp + out.fp > 0 { out.precision = out.tp as f64 / (out.tp + out.fp) as f64; }
        if out.precision + out.recall > 0.0 { out.f1 = 2.0 * out.precision * out.recall / (out.precision + out.recall); }
        if out.samples > 0 { out.accuracy = (out.tp + out.tn) as f64 / out.samples as f64; }
        if out.positives > 0 {
            rows.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(Ordering::Equal));
            let mut tp = 0u64; let mut fp = 0u64; let mut sum = 0.0;
            for (_, label) in rows {
                if label > 0 { tp += 1; sum += tp as f64 / (tp + fp) as f64; } else { fp += 1; }
            }
            out.pr_auc = sum / out.positives as f64;
        }
        out
    }
}

// ---------------------------------------------------------------------------
// labels

#[derive(Clone, Debug, Default)]
pub struct LabelSet {
    pub blocked: HashSet<String>,
    pub host_by_ip: HashMap<String, Vec<String>>,
    pub host_count: usize,
    pub updated: Option<Ts>,
}

impl LabelSet {
    pub fn hosts_for(&self, ip: &str) -> &[String] {
        self.host_by_ip.get(ip).map(Vec::as_slice).unwrap_or(&[])
    }

    pub fn is_blocked(&self, host: &str) -> bool {
        let h = host.trim_end_matches('.').to_lowercase();
        if h.is_empty() { return false; }
        for (i, c) in h.char_indices() {
            if i == 0 || c == '.' {
                if self.blocked.contains(&h[i..]) { return true; }
            }
        }
        false
    }
}

#[derive(Deserialize)]
struct DnsMapFile {
    #[serde(default)] updated_at: String,
    #[serde(default)] hosts: HashMap<String, Vec<String>>,
}

pub fn load_labels(block_events: &str, dns_map: &str, quic_sni: &str) -> LabelSet {
    let mut l = LabelSet::default();
    let mut add_host = |ip: &str, host: &str| {
        let host = host.trim_end_matches('.').to_lowercase();
        if ip.is_empty() || host.is_empty() { return; }
        let list = l.host_by_ip.entry(ip.to_string()).or_default();
        if !list.iter().any(|h| h == &host) { list.push(host); }
    };

    if !block_events.is_empty() {
        for path in [block_events.to_string(), format!("{}.1", block_events)] {
            let f = match fs::File::open(&path) { Ok(f) => f, Err(_) => continue };
            for line in BufReader::new(f).lines().map_while(Result::ok) {
                if line.trim().is_empty() { continue; }
                let v: serde_json::Value = match serde_json::from_str(&line) { Ok(v) => v, Err(_) => continue };
                let host = v.get("host").and_then(|x| x.as_str()).unwrap_or("").trim_end_matches('.').to_lowercase();
                let kind = v.get("kind").and_then(|x| x.as_str()).unwrap_or("");
                let engine = v.get("engine").and_then(|x| x.as_str()).unwrap_or("");
                if host.is_empty() || kind == "css" || kind == "semantic" || engine == "dfi" { continue; }
                l.blocked.insert(host);
            }
        }
    }

    if !dns_map.is_empty() {
        if let Ok(b) = fs::read(dns_map) {
            if let Ok(m) = serde_json::from_slice::<DnsMapFile>(&b) {
                l.updated = parse_rfc3339(&m.updated_at);
                l.host_count = m.hosts.len();
                for (host, ips) in m.hosts {
                    for ip in ips { if !ip.is_empty() { add_host(&ip, &host); } }
                }
            }
        }
    }

    if !quic_sni.is_empty() {
        if let Ok(b) = fs::read(quic_sni) {
            if let Ok(m) = serde_json::from_slice::<DnsMapFile>(&b) {
                for (ip, names) in m.hosts {
                    for host in names { add_host(&ip, &host); }
                }
            }
        }
    }
    l
}

// ---------------------------------------------------------------------------
// outputs

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct Status {
    #[serde(skip_serializing_if = "Option::is_none")] pub started_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")] pub updated_at: Option<String>,
    pub uptime_sec: i64,
    pub engine: String,
    pub version: String,
    pub mode: String,
    pub flow_dir: String,
    pub out_dir: String,
    pub model_path: String,
    pub block_path: String,
    #[serde(skip_serializing_if = "Option::is_none")] pub source_updated_at: Option<String>,
    pub source_age_sec: i64,
    pub snapshots: u64,
    pub flows_scored: u64,
    pub closed_scored: u64,
    pub suspicious: u64,
    pub closed_suspicious: u64,
    pub max_score: i32,
    pub top_class: String,
    pub model_samples: u64,
    pub model_positives: u64,
    pub model_negatives: u64,
    pub model_accuracy: f64,
    pub model_ready: bool,
    pub block_threshold: f64,
    pub min_samples: u64,
    pub min_positives: u64,
    pub learned: u64,
    pub learned_positive: u64,
    pub learned_negative: u64,
    pub labeled_hosts: usize,
    pub gate_flows: u64,
    pub gate_score: u64,
    pub gate_model: u64,
    pub gate_host: u64,
    pub gate_all: u64,
    pub gate_known: u64,
    pub gate_video: u64,
    pub would_block: u64,
    pub shadow_emitted: u64,
    pub holdout_samples: u64,
    pub holdout_positives: u64,
    pub holdout_negatives: u64,
    pub holdout_precision: f64,
    pub holdout_recall: f64,
    pub holdout_f1: f64,
    pub holdout_accuracy: f64,
    pub holdout_pr_auc: f64,
    pub holdout_threshold: f64,
    #[serde(skip_serializing_if = "Option::is_none")] pub holdout_updated_at: Option<String>,
    pub skipped_known: u64,
    pub skipped_video: u64,
    pub blocks_emitted: u64,
    pub dns_map_hosts: usize,
    pub dns_map_age_sec: i64,
    pub assoc_flows: usize,
    pub assoc_candidates: usize,
    pub assoc_window_sec: i64,
    pub assoc_same_ip: usize,
    pub assoc_cross_ip: usize,
    pub assoc_blocks: u64,
    #[serde(skip_serializing_if = "String::is_empty")] pub last_error: String,
    pub running: bool,
}

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct BlockEntry {
    pub host: String,
    pub ip: String,
    pub port: u16,
    pub proto: String,
    pub class: String,
    pub score: i32,
    pub probability: f64,
    #[serde(skip_serializing_if = "String::is_empty")] pub reason: String,
    pub expires_at: String,
}

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct BlockFile {
    pub generated_at: String,
    pub mode: String,
    pub ready: bool,
    pub threshold: f64,
    pub entries: Vec<BlockEntry>,
}

pub fn write_json<T: Serialize>(path: &str, v: &T) -> Result<(), String> {
    let b = serde_json::to_vec_pretty(v).map_err(|e| e.to_string())?;
    let tmp = format!("{}.tmp", path);
    if let Some(dir) = Path::new(path).parent() { fs::create_dir_all(dir).map_err(|e| e.to_string())?; }
    fs::write(&tmp, b).map_err(|e| e.to_string())?;
    fs::rename(&tmp, path).map_err(|e| e.to_string())
}

pub fn ensure_dir(path: &str) -> Result<(), String> {
    fs::create_dir_all(path).map_err(|e| e.to_string())
}

pub fn read_snapshot(path: &str) -> Result<FlowSnapshotIn, String> {
    let b = fs::read(path).map_err(|e| e.to_string())?;
    serde_json::from_slice(&b).map_err(|e| format!("decode {}: {}", path, e))
}

// ---------------------------------------------------------------------------
// labels helpers

pub fn label_weight(label: &str) -> f64 {
    match label {
        "engine-block" => 0.55,
        "heuristic-positive" => 0.15,
        "engine-allow" => 0.30,
        "heuristic-negative" => 0.20,
        _ => 1.0,
    }
}

pub fn classify_label(labels: &LabelSet, rec: &FlowRecord, hosts: &[String], score: i32) -> (i32, String, String) {
    // DNS map 通常只覆盖已放行的解析结果；被 DNS 前置阻断的广告域名没有 IP
    // 映射。TLS SNI 是流本身携带的真实目标，优先级高于 IP→host。
    if !rec.sni.is_empty() && labels.is_blocked(&rec.sni) {
        return (1, "engine-block".into(), rec.sni.clone());
    }
    for h in hosts {
        if labels.is_blocked(h) { return (1, "engine-block".into(), h.clone()); }
    }
    if let Some(h) = hosts.first() {
        if score <= 35 && rec.bytes <= 512 * 1024 { return (0, "engine-allow".into(), h.clone()); }
        return (0, String::new(), h.clone());
    }
    if !rec.sni.is_empty() {
        if score <= 35 && rec.bytes <= 512 * 1024 { return (0, "engine-allow".into(), rec.sni.clone()); }
        return (0, String::new(), rec.sni.clone());
    }
    if score >= 80 { return (1, "heuristic-positive".into(), String::new()); }
    if score <= 15 { return (0, "heuristic-negative".into(), String::new()); }
    (0, String::new(), String::new())
}

// ---------------------------------------------------------------------------
// shadow log event

pub fn write_shadow(path: &str, ev: &ShadowEvent) -> Result<(), String> {
    let b = serde_json::to_vec(ev).map_err(|e| e.to_string())?;
    if let Some(dir) = Path::new(path).parent() { fs::create_dir_all(dir).map_err(|e| e.to_string())?; }
    if let Ok(meta) = fs::metadata(path) { if meta.len() > 32 * 1024 * 1024 { let _ = fs::rename(path, format!("{}.1", path)); } }
    let mut f = fs::OpenOptions::new().create(true).append(true).open(path).map_err(|e| e.to_string())?;
    f.write_all(&b).map_err(|e| e.to_string())?;
    f.write_all(b"\n").map_err(|e| e.to_string())
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct ShadowEvent {
    pub time: String,
    pub host: String,
    pub ip: String,
    pub port: u16,
    pub proto: String,
    pub class: String,
    pub score: i32,
    pub probability: f64,
    pub ready: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<String>,
}

// ---------------------------------------------------------------------------
// small file helpers

pub fn tail_lines(path: &str, offset: &mut i64, max_line: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut f = match fs::File::open(path) { Ok(f) => f, Err(_) => return out };
    let len = match f.metadata() { Ok(m) => m.len() as i64, Err(_) => return out };
    if len < *offset { *offset = 0; }
    if f.seek(SeekFrom::Start(*offset as u64)).is_err() { return out; }
    let mut r = BufReader::new(f);
    let mut line = String::new();
    loop {
        line.clear();
        match r.read_line(&mut line) { Ok(0) => break, Ok(_) => {}, Err(_) => break }
        if line.len() > max_line { continue; }
        let t = line.trim();
        if !t.is_empty() { out.push(t.to_string()); }
    }
    if let Ok(meta) = fs::metadata(path) { *offset = meta.len() as i64; }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec_video() -> FlowRecord {
        FlowRecord {
            proto: "udp".into(), server_port: 443, duration_ms: 4000, packets: 7, bytes: 6505,
            down_bytes: 6505, down_packets: 7, pkt_len_bins: [0, 0, 0, 0, 0, 7, 0, 0],
            iat_bins: [0, 0, 0, 0, 0, 0, 5, 0], bursts: 3,
            ..Default::default()
        }
    }

    #[test]
    fn quic_video_like() {
        let (r, f) = analyze(&rec_video());
        assert_eq!(r.class, "quic-video");
        assert!(r.score >= 70, "score={}", r.score);
        assert_eq!(f.down_ratio, 1.0);
    }

    #[test]
    fn zero_flow() {
        let (r, f) = analyze(&FlowRecord::default());
        assert_eq!(r.score, 0);
        assert_eq!(f.down_ratio, 0.0);
        assert_eq!(f.avg_packet, 0.0);
    }

    #[test]
    fn prior_model_video_above_tiny() {
        let m = prior_model();
        let video = FlowRecord { proto: "tcp".into(), server_port: 443, bytes: 80 * 1024, down_bytes: 76 * 1024, down_packets: 60, packets: 70, duration_ms: 8000, bursts: 4, ..Default::default() };
        let (_, vf) = analyze(&video);
        let vp = m.probability(&model_features(&vf, &video));
        let tiny = FlowRecord { proto: "tcp".into(), server_port: 443, bytes: 800, down_bytes: 400, down_packets: 3, packets: 6, duration_ms: 400, bursts: 1, ..Default::default() };
        let (_, tf) = analyze(&tiny);
        let tp = m.probability(&model_features(&tf, &tiny));
        assert!(vp > tp, "video {} <= tiny {}", vp, tp);
    }

    #[test]
    fn train_positive_moves_up() {
        let mut m = prior_model();
        let r = FlowRecord { proto: "tcp".into(), server_port: 443, bytes: 12 * 1024, down_bytes: 11 * 1024, packets: 20, down_packets: 18, duration_ms: 900, bursts: 2, ..Default::default() };
        let (_, f) = analyze(&r);
        let x = model_features(&f, &r);
        let before = m.probability(&x);
        for _ in 0..20 { m.train_weighted(&x, 1, "engine-block", 0.1, 1.0); }
        let after = m.probability(&x);
        assert!(after > before, "{} -> {}", before, after);
        assert_eq!(m.samples, 20);
        assert_eq!(m.positives, 20);
    }

    #[test]
    fn host_context_counts_and_purges() {
        let mut h = HostContext::new(10, 100);
        let now = Ts::now();
        h.observe("ads.example", "client-a", "203.0.113.1", "f1", now);
        h.observe("ads.example", "client-b", "203.0.113.2", "f2", now);
        h.observe("ads.example", "client-a", "203.0.113.1", "f3", now);
        let st = h.observe("ads.example", "client-a", "203.0.113.1", "f1", now);
        assert_eq!((st.flows, st.clients, st.ips), (3, 2, 2));
        let st = h.observe("ads.example", "client-a", "203.0.113.1", "f4", now.add_secs(20));
        assert_eq!(st.flows, 1);
    }

    #[test]
    fn association_finds_video_ad_candidate() {
        let now = Ts::now();
        let mut a = Associator::new(60, 100);
        let content = FlowRecord {
            id: "c>s/443".into(), client: "192.168.10.20".into(), server: "203.0.113.9".into(),
            server_port: 443, proto: "tcp".into(), first_seen: now.add_secs(-20).rfc3339(),
            last_seen: now.rfc3339(), duration_ms: 20000, packets: 860, bytes: 1100 * 1024,
            down_packets: 800, down_bytes: 1024 * 1024, max_gap_ms: 120,
            iat_bins: [0, 0, 0, 0, 0, 3, 1, 0], ..Default::default()
        };
        let cand = FlowRecord {
            id: "a>s/443".into(), client: "192.168.10.20".into(), server: "203.0.113.9".into(),
            server_port: 443, proto: "tcp".into(), first_seen: now.add_secs(-1).rfc3339(),
            last_seen: now.rfc3339(), duration_ms: 800, packets: 66, bytes: 70 * 1024,
            down_packets: 60, down_bytes: 64 * 1024, max_gap_ms: 1200,
            iat_bins: [0, 0, 0, 0, 0, 3, 1, 0], ..Default::default()
        };
        a.observe(&content, "", false, now);
        a.observe(&cand, "ads.example", false, now);
        let got = a.snapshot(now);
        assert_eq!(got.len(), 1, "{:?}", got);
        assert_eq!(got[0].candidate_id, cand.id);
        assert!(got[0].score >= 55);
        assert_eq!(got[0].candidate_host, "ads.example");
    }

    #[test]
    fn blocked_candidate_skipped() {
        let now = Ts::now();
        let mut a = Associator::new(60, 100);
        let content = FlowRecord {
            id: "c".into(), client: "c1".into(), server: "1.1.1.1".into(), server_port: 443, proto: "tcp".into(),
            first_seen: now.add_secs(-5).rfc3339(), last_seen: now.rfc3339(), duration_ms: 5000,
            packets: 200, bytes: 600 * 1024, down_packets: 190, down_bytes: 550 * 1024, ..Default::default()
        };
        let cand = FlowRecord {
            id: "a".into(), client: "c1".into(), server: "1.1.1.1".into(), server_port: 443, proto: "tcp".into(),
            first_seen: now.add_secs(-1).rfc3339(), last_seen: now.rfc3339(), duration_ms: 500,
            packets: 30, bytes: 40 * 1024, down_packets: 28, down_bytes: 38 * 1024, ..Default::default()
        };
        a.observe(&content, "", false, now);
        a.observe(&cand, "known.example", true, now);
        assert!(a.snapshot(now).is_empty());
    }


    #[test]
    fn sni_labels_blocked_without_dns_map() {
        let mut labels = LabelSet::default();
        labels.blocked.insert("ads.example.com".into());
        let rec = FlowRecord { sni: "ads.example.com".into(), bytes: 4096, ..Default::default() };
        let (y, label, host) = classify_label(&labels, &rec, &[], 10);
        assert_eq!(y, 1);
        assert_eq!(label, "engine-block");
        assert_eq!(host, "ads.example.com");
    }

    #[test]
    fn holdout_keeps_positive_samples() {
        let mut h = Holdout::new(20, 8);
        let mut x = HashMap::new();
        x.insert("bytes".to_string(), 1.0);
        let mut negs = 0;
        for i in 0..200 {
            let key = format!("neg-{i}");
            if h.observe(&key, &key, "neg.example", &x, 0, "engine-allow", Ts::now()) {
                negs += 1;
            }
            if negs >= 8 { break; }
        }
        assert_eq!(negs, 8);
        let mut added = 0;
        for i in 0..200 {
            let key = format!("pos-{i}");
            if h.observe(&key, &key, "ads.example", &x, 1, "engine-block", Ts::now()) {
                added += 1;
            }
            if h.positive_count() >= 4 { break; }
        }
        assert!(added > 0, "positive floor should admit positives");
        assert!(h.positive_count() >= 1);
    }

    #[test]
    fn timezone_offset_parse() {
        assert_eq!(parse_tz_offset("Asia/Shanghai"), Some(8 * 3600));
        assert_eq!(parse_tz_offset("CST-8"), Some(8 * 3600));
        assert_eq!(parse_tz_offset("UTC0"), Some(0));
        assert_eq!(parse_tz_offset("EST5"), Some(-5 * 3600));
        assert_eq!(format_offset(8 * 3600), "+08:00");
    }
}
