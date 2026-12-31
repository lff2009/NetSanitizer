//! DNS 层轻量安全观察（DGA / DNS 隧道 / NXDOMAIN 洪泛 / DNS rebinding）。
//!
//! 与 Go `internal/dnssecurity` 同口径：
//! - 默认 `shadow`：只打分、只写状态与事件，绝不改变解析结果；
//! - 只有 `block` 模式且分数达到 `block_score` 才让 DNS 层返回 NXDOMAIN；
//! - 只用查询元数据，不保存解析内容；
//! - 父域白名单只降低启发式误报（-25 分），不隐藏 rebinding 证据。
//!
//! 状态写入 `/tmp/netsanitizer-security/rust-dns.json`（Go 侧占用 `dns.json`，两者互不覆盖），
//! 同时由边缘把内存态注入状态文档的 `security.dns`，LuCI 概览直接读状态文档。

use serde_json::json;
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const ACTION_ALERT: &str = "alert";
const ACTION_BLOCK: &str = "block";

#[derive(Clone)]
pub struct Config {
    pub enabled: bool,
    pub mode: String,
    pub window: Duration,
    pub block_score: u32,
    pub alert_score: u32,
    pub max_clients: usize,
    pub status_path: String,
    pub event_path: String,
    pub allow_parents: Vec<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enabled: true,
            mode: "shadow".to_string(),
            window: Duration::from_secs(300),
            block_score: 85,
            alert_score: 65,
            max_clients: 256,
            status_path: "/tmp/netsanitizer-security/rust-dns.json".to_string(),
            event_path: "/tmp/netsanitizer-security/rust-events.jsonl".to_string(),
            allow_parents: allow_parents(),
        }
    }
}

/// 常见系统/浏览器遥测与 CDN 父域：随机子域多，但不应因"看起来随机"被直接封禁。
fn allow_parents() -> Vec<String> {
    [
        "google.com",
        "gstatic.com",
        "googleapis.com",
        "apple.com",
        "icloud.com",
        "microsoft.com",
        "windows.com",
        "cloudflare.com",
        "cloudfront.net",
        "akamai.net",
        "akamaized.net",
        "bing.com",
        "baidu.com",
        "qq.com",
        "tencent.com",
        "weixin.qq.com",
        "alibaba.com",
        "aliyun.com",
        "alicdn.com",
        "taobao.com",
        "tmall.com",
        "jd.com",
        "10086.cn",
        "189.cn",
        "10010.com",
        "bilibili.com",
        "hdslb.com",
        "iqiyi.com",
        "qiyi.com",
        "douyin.com",
        "bytedance.com",
        "byteimg.com",
        "snssdk.com",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

#[derive(Debug, Default, Clone)]
pub struct Decision {
    pub block: bool,
    pub score: u32,
    pub reason: String,
}

#[derive(Default)]
struct AnswerState {
    public: bool,
    private: bool,
    updated: Option<Instant>,
}

#[derive(Default)]
struct ClientState {
    name: String,
    queries: VecDeque<(Instant, String, u16)>,
    subs: HashMap<String, HashMap<String, Instant>>,
    answers: HashMap<String, AnswerState>,
    total: u64,
    nx: u64,
    alerts: u64,
    blocks: u64,
    last_score: u32,
    last_why: String,
    last_host: String,
    last_at: Option<Instant>,
}

pub struct Monitor {
    cfg: Config,
    started: Instant,
    clients: Mutex<HashMap<String, ClientState>>,
    queries: AtomicU64,
    alerts: AtomicU64,
    blocks: AtomicU64,
}

impl Monitor {
    pub fn new(cfg: Config) -> Arc<Self> {
        let mut cfg = cfg;
        if cfg.window.is_zero() {
            cfg.window = Duration::from_secs(300);
        }
        if cfg.block_score == 0 || cfg.block_score > 100 {
            cfg.block_score = 85;
        }
        if cfg.alert_score == 0 || cfg.alert_score >= cfg.block_score {
            cfg.alert_score = cfg.block_score.saturating_sub(20);
        }
        if cfg.max_clients == 0 {
            cfg.max_clients = 256;
        }
        if cfg.mode != "block" {
            cfg.mode = "shadow".to_string();
        }
        Arc::new(Self {
            cfg,
            started: Instant::now(),
            clients: Mutex::new(HashMap::new()),
            queries: AtomicU64::new(0),
            alerts: AtomicU64::new(0),
            blocks: AtomicU64::new(0),
        })
    }

    pub fn enabled(&self) -> bool {
        self.cfg.enabled
    }

    pub fn mode(&self) -> &str {
        &self.cfg.mode
    }

    /// 向递归上游发起查询前调用。`block=true` 表示 DNS 层可返回 NXDOMAIN（仅 block 模式）。
    pub fn query(&self, name: &str, qtype: u16, client: &str) -> Decision {
        if !self.cfg.enabled {
            return Decision::default();
        }
        let name = normalize_name(name);
        if name.is_empty() {
            return Decision::default();
        }
        let client = normalize_client(client);
        let now = Instant::now();
        self.queries.fetch_add(1, Ordering::Relaxed);
        let mut map = match self.clients.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        if !map.contains_key(&client) && map.len() >= self.cfg.max_clients {
            // 低流量场景淘汰最久未活动的客户端，避免无界增长。
            if let Some(k) = map
                .iter()
                .min_by_key(|(_, c)| c.last_at.map(|t| now.duration_since(t)).unwrap_or_default())
                .map(|(k, _)| k.clone())
            {
                map.remove(&k);
            }
        }
        let cs = map.entry(client.clone()).or_insert_with(|| ClientState {
            name: client.clone(),
            ..Default::default()
        });
        cs.total += 1;
        cs.queries.push_back((now, name.clone(), qtype));
        prune_queries(cs, now, self.cfg.window);
        let (parent, sub) = split_name(&name);
        observe_sub(cs, &parent, &sub, now, self.cfg.window);

        let (score, reasons) = self.score(cs, &name, qtype, now);
        let d = self.finish(cs, &name, &client, score, reasons, now);
        // 持锁期间无法 await，落事件用阻塞写（低频，且 alert 才写）。
        if d.score >= self.cfg.alert_score {
            self.record(&client, &name, qtype, &d, now, cs);
        }
        d
    }

    /// 收到上游/缓存应答后调用：用于发现同一域名同时返回公网与内网地址的 rebinding，
    /// 以及在返回客户端前阻断高置信度应答。
    pub fn answer(&self, name: &str, qtype: u16, client: &str, rcode: u32, ips: &[String]) -> Decision {
        if !self.cfg.enabled {
            return Decision::default();
        }
        let name = normalize_name(name);
        if name.is_empty() {
            return Decision::default();
        }
        let client = normalize_client(client);
        let now = Instant::now();
        let mut map = match self.clients.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        let cs = map.entry(client.clone()).or_insert_with(|| ClientState {
            name: client.clone(),
            ..Default::default()
        });
        if rcode == 3 {
            cs.nx += 1;
        }
        if qtype == 1 || qtype == 28 {
            let st = cs.answers.entry(name.clone()).or_default();
            st.updated = Some(now);
            for raw in ips {
                if let Ok(ip) = raw.trim().parse::<IpAddr>() {
                    if ip.is_loopback() || is_private(ip) {
                        st.private = true;
                    } else {
                        st.public = true;
                    }
                }
            }
        }
        prune_answers(cs, now, self.cfg.window);
        let (score, reasons) = self.score(cs, &name, qtype, now);
        let d = self.finish(cs, &name, &client, score, reasons, now);
        if d.score >= self.cfg.alert_score {
            self.record(&client, &name, qtype, &d, now, cs);
        }
        d
    }

    fn score(&self, cs: &ClientState, name: &str, qtype: u16, now: Instant) -> (u32, Vec<String>) {
        let mut score: i32 = 0;
        let mut reasons: Vec<String> = Vec::new();
        let mut add = |n: i32, why: String| {
            if n > 0 {
                score += n;
                if !why.is_empty() {
                    reasons.push(why);
                }
            }
        };

        let window_min = (self.cfg.window.as_secs_f64() / 60.0).max(1.0);
        let rate = cs.queries.len() as f64 / window_min;
        if rate >= 300.0 {
            add(45, format!("query-rate:{rate:.0}/min"));
        } else if rate >= 150.0 {
            add(25, format!("query-rate:{rate:.0}/min"));
        } else if rate >= 80.0 {
            add(8, format!("query-rate:{rate:.0}/min"));
        }

        let (parent, sub) = split_name(name);
        let (uniq, avg_len, max_ent) = parent_stats(cs.subs.get(&parent), now, self.cfg.window);
        let label_ent = entropy(&sub);
        let vowel = vowel_ratio(&sub);
        if sub.len() >= 10 && label_ent >= 3.3 && vowel < 0.28 {
            add(35, format!("dga-label:ent={label_ent:.1},vowel={:.0}%", vowel * 100.0));
        } else if sub.len() >= 16 && label_ent >= 3.6 {
            add(15, "random-label".to_string());
        }

        if uniq >= 25 && avg_len >= 16.0 && max_ent >= 3.5 {
            let why = format!("dns-tunnel:subs={uniq},avg={avg_len:.0}");
            if qtype == 16 {
                add(60, format!("{why},txt"));
            } else if rate >= 80.0 {
                add(55, why);
            } else {
                add(40, why);
            }
        } else if uniq >= 18 && avg_len >= 18.0 && max_ent >= 3.8 {
            add(30, format!("dns-subdomain-burst:subs={uniq}"));
        }

        if cs.total >= 20 {
            let ratio = cs.nx as f64 / cs.total as f64;
            if ratio >= 0.70 {
                add(20, format!("nxdomain-ratio:{:.0}%", ratio * 100.0));
            } else if ratio >= 0.50 {
                add(10, format!("nxdomain-ratio:{:.0}%", ratio * 100.0));
            }
        }

        if let Some(st) = cs.answers.get(name) {
            if st.public && st.private && !is_local_name(name) {
                add(90, "dns-rebinding:public+private".to_string());
            }
        }

        if self.allow_parent(&parent) {
            if score > 0 {
                reasons.push("allow-parent".to_string());
            }
            score -= 25;
            if score < 0 {
                score = 0;
            }
        }
        ((score.min(100)) as u32, reasons)
    }

    fn finish(
        &self,
        cs: &mut ClientState,
        name: &str,
        _client: &str,
        score: u32,
        reasons: Vec<String>,
        now: Instant,
    ) -> Decision {
        let mut why = reasons.join("; ");
        if why.is_empty() {
            why = "signal".to_string();
        }
        cs.last_score = score;
        cs.last_why = why.clone();
        cs.last_host = name.to_string();
        cs.last_at = Some(now);

        let parent = split_name(name).0;
        if score >= self.cfg.block_score && self.cfg.mode == "block" && !self.allow_parent(&parent) {
            cs.blocks += 1;
            self.blocks.fetch_add(1, Ordering::Relaxed);
            return Decision { block: true, score, reason: why };
        }
        if score >= self.cfg.alert_score {
            cs.alerts += 1;
            self.alerts.fetch_add(1, Ordering::Relaxed);
        }
        Decision { block: false, score, reason: why }
    }

    /// 落事件：单行 JSON。调用方已保证只有 score ≥ alert_score 才会进来。
    fn record(&self, client: &str, name: &str, qtype: u16, d: &Decision, _now: Instant, _cs: &mut ClientState) {
        if self.cfg.event_path.is_empty() {
            return;
        }
        let action = if d.block { ACTION_BLOCK } else { ACTION_ALERT };
        let line = json!({
            "time": rfc3339_utc(now_epoch()),
            "engine": "dns-security",
            "client": client,
            "host": name,
            "qtype": qtype,
            "score": d.score,
            "action": action,
            "reason": d.reason,
        });
        if let Ok(mut s) = serde_json::to_string(&line) {
            s.push('\n');
            if let Some(dir) = std::path::Path::new(&self.cfg.event_path).parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            use std::io::Write;
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.cfg.event_path)
            {
                let _ = f.write_all(s.as_bytes());
            }
        }
    }

    fn allow_parent(&self, parent: &str) -> bool {
        let p = parent.trim().trim_end_matches('.').to_ascii_lowercase();
        if p.is_empty() {
            return false;
        }
        self.cfg.allow_parents.iter().any(|a| {
            let a = a.trim().trim_end_matches('.').to_ascii_lowercase();
            !a.is_empty() && (p == a || p.ends_with(&format!(".{a}")))
        })
    }

    /// 概览 `security.dns` 读的结构，与 Go `dnssecurity.Status` 同名。
    pub fn status_json(&self) -> serde_json::Value {
        let mut top: Vec<serde_json::Value> = Vec::new();
        let clients = match self.clients.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        for cs in clients.values() {
            if cs.last_score == 0 && cs.alerts == 0 {
                continue;
            }
            top.push(json!({
                "client": cs.name,
                "score": cs.last_score,
                "reason": cs.last_why,
                "host": cs.last_host,
                "queries": cs.total,
                "alerts": cs.alerts,
                "blocks": cs.blocks,
            }));
        }
        top.sort_by(|a, b| {
            let sa = a.get("score").and_then(|v| v.as_u64()).unwrap_or(0);
            let sb = b.get("score").and_then(|v| v.as_u64()).unwrap_or(0);
            sb.cmp(&sa)
        });
        top.truncate(8);
        json!({
            "running": self.cfg.enabled,
            "enabled": self.cfg.enabled,
            "mode": self.cfg.mode,
            "window_sec": self.cfg.window.as_secs(),
            "block_score": self.cfg.block_score,
            "alert_score": self.cfg.alert_score,
            "queries": self.queries.load(Ordering::Relaxed),
            "alerts": self.alerts.load(Ordering::Relaxed),
            "blocks": self.blocks.load(Ordering::Relaxed),
            "clients": clients.len(),
            "uptime_sec": self.started.elapsed().as_secs(),
            "top": top,
        })
    }

    /// 周期落盘状态文件（Go 侧 2 秒；这里 5 秒，够 LuCI 3 秒轮询读到）。
    pub fn spawn_flush(self: Arc<Self>) {
        if !self.cfg.enabled || self.cfg.status_path.is_empty() {
            return;
        }
        let path = self.cfg.status_path.clone();
        if let Some(dir) = std::path::Path::new(&path).parent() {
            if !dir.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(dir);
            }
        }
        tokio::spawn(async move {
            loop {
                let doc = self.status_json();
                if let Ok(bytes) = serde_json::to_vec_pretty(&doc) {
                    let tmp = format!("{path}.tmp");
                    if tokio::fs::write(&tmp, bytes).await.is_ok() {
                        let _ = tokio::fs::rename(&tmp, &path).await;
                    }
                }
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });
    }
}

fn normalize_name(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn now_epoch() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// UTC RFC3339，供事件行使用（状态文件的时间由 LuCI 按 mtime 展示）。
fn rfc3339_utc(epoch: u64) -> String {
    let days = (epoch / 86_400) as i64;
    let secs = (epoch % 86_400) as u32;
    // 民用历换算（Howard Hinnant 算法），避免引入 chrono。
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

fn normalize_client(client: &str) -> String {
    let c = client.trim();
    if c.is_empty() {
        "unknown".to_string()
    } else {
        c.to_string()
    }
}

fn split_name(name: &str) -> (String, String) {
    let n = normalize_name(name);
    if n.is_empty() {
        return (String::new(), String::new());
    }
    let parts: Vec<&str> = n.split('.').collect();
    if parts.len() == 1 {
        return (n.clone(), n);
    }
    let sub = parts[0].to_string();
    let parent = parts[parts.len() - 2..].join(".");
    (parent, sub)
}

fn is_local_name(name: &str) -> bool {
    let n = normalize_name(name);
    [".local", ".lan", ".home.arpa", ".internal"]
        .iter()
        .any(|s| n.ends_with(s))
}

fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local() || v4.is_broadcast() || v4.is_unspecified(),
        IpAddr::V6(v6) => v6.is_unique_local() || v6.is_unicast_link_local() || v6.is_unspecified(),
    }
}

fn prune_queries(cs: &mut ClientState, now: Instant, window: Duration) {
    while let Some((at, _, _)) = cs.queries.front() {
        if now.duration_since(*at) > window {
            cs.queries.pop_front();
        } else {
            break;
        }
    }
    while cs.queries.len() > 512 {
        cs.queries.pop_front();
    }
}

fn observe_sub(cs: &mut ClientState, parent: &str, sub: &str, now: Instant, window: Duration) {
    if parent.is_empty() || sub.is_empty() {
        return;
    }
    if !cs.subs.contains_key(parent) && cs.subs.len() >= 128 {
        if let Some(k) = cs.subs.keys().next().cloned() {
            cs.subs.remove(&k);
        }
    }
    let set = cs.subs.entry(parent.to_string()).or_default();
    set.insert(sub.to_string(), now);
    set.retain(|_, at| now.duration_since(*at) <= window);
    if set.is_empty() {
        cs.subs.remove(parent);
    }
}

fn prune_answers(cs: &mut ClientState, now: Instant, window: Duration) {
    cs.answers.retain(|_, st| match st.updated { Some(t) => now.duration_since(t) <= window, None => false });
    while cs.answers.len() > 256 {
        if let Some(k) = cs.answers.keys().next().cloned() {
            cs.answers.remove(&k);
        } else {
            break;
        }
    }
}

fn parent_stats(set: Option<&HashMap<String, Instant>>, now: Instant, window: Duration) -> (usize, f64, f64) {
    let Some(set) = set else {
        return (0, 0.0, 0.0);
    };
    let mut n = 0usize;
    let mut total_len = 0usize;
    let mut max_ent = 0.0f64;
    for (sub, at) in set {
        if now.duration_since(*at) > window {
            continue;
        }
        n += 1;
        total_len += sub.len();
        let e = entropy(sub);
        if e > max_ent {
            max_ent = e;
        }
    }
    if n == 0 {
        return (0, 0.0, 0.0);
    }
    (n, total_len as f64 / n as f64, max_ent)
}

fn entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let lower = s.to_ascii_lowercase();
    let mut counts: HashMap<u8, usize> = HashMap::new();
    for b in lower.as_bytes() {
        *counts.entry(*b).or_insert(0) += 1;
    }
    let n = lower.len() as f64;
    let mut e = 0.0;
    for c in counts.values() {
        let p = *c as f64 / n;
        e -= p * p.log2();
    }
    e
}

fn vowel_ratio(s: &str) -> f64 {
    let lower = s.to_ascii_lowercase();
    let mut v = 0usize;
    let mut letters = 0usize;
    for b in lower.as_bytes() {
        if !b.is_ascii_alphabetic() {
            continue;
        }
        letters += 1;
        if matches!(*b, b'a' | b'e' | b'i' | b'o' | b'u') {
            v += 1;
        }
    }
    if letters == 0 {
        return 1.0;
    }
    v as f64 / letters as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mon(mode: &str) -> Arc<Monitor> {
        let mut cfg = Config::default();
        cfg.mode = mode.to_string();
        cfg.event_path = String::new();
        cfg.status_path = String::new();
        Monitor::new(cfg)
    }

    #[test]
    fn normal_domain_scores_low() {
        let m = mon("block");
        let d = m.query("www.baidu.com", 1, "192.168.1.10");
        assert_eq!(d.score, 0);
        assert!(!d.block);
    }

    #[test]
    fn rebinding_blocks_in_block_mode() {
        let m = mon("block");
        m.query("rebind.example", 1, "192.168.1.20");
        let d = m.answer("rebind.example", 1, "192.168.1.20", 0, &["1.2.3.4".into(), "192.168.1.1".into()]);
        assert!(d.score >= 85, "score={} reason={}", d.score, d.reason);
        assert!(d.block);
    }

    #[test]
    fn shadow_mode_never_blocks() {
        let m = mon("shadow");
        m.query("rebind2.example", 1, "192.168.1.21");
        let d = m.answer("rebind2.example", 1, "192.168.1.21", 0, &["1.2.3.4".into(), "10.0.0.1".into()]);
        assert!(d.score >= 85);
        assert!(!d.block, "shadow 模式不得阻断");
    }

    #[test]
    fn allow_parent_softens_dga_score() {
        let a = mon("shadow");
        let b = mon("shadow");
        // 同一条随机标签：allow-parent 域（bytedance.com）应比普通域得分低。
        let da = a.query("xk2j9q7zv1p3.bytedance.com", 1, "c1");
        let db = b.query("xk2j9q7zv1p3.foo-cdn.example", 1, "c1");
        assert!(da.score < db.score, "allow={} plain={}", da.score, db.score);
    }

    #[test]
    fn entropy_and_vowel_helpers() {
        assert!(entropy("qwzxkjhq") > 2.5);
        assert!(vowel_ratio("bcdfgh") == 0.0);
        assert!(vowel_ratio("aeiou") > 0.99);
    }
}
