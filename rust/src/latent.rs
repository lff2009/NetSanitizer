// 潜在特征模型（latent）的 Rust 实现。
//
// 与 Go internal/latent 保持同一口径：特征定义、哈希方式、分桶、sigmoid
// 完全相同，模型文件 /etc/netsanitizer/latent.model.json 两端共用，方便 A/B 对拍。
// 差异只有两处已知口径说明：
//   1) 小写化用 ASCII 小写（Go 用 unicode.ToLower），中文等非 ASCII 结果可能
//      有细微差别，但训练语料以 URL/HTML 结构 token 为主，影响可忽略；
//   2) 查询参数名不做 percent 解码（Go 会解码），只有带转义参数名的极少数
//      请求会多/少一个特征。
//
// host 的端口在两端都剥离（Go 用 u.Hostname()，这里手动剥 `:port` 与 `[v6]`），
// 否则带端口的 URL 会生成 `h:example.com:8080` 这类 Go 端不存在的特征桶。
//
// 该模型只产出影子分数：shadow 模式只累计候选，不参与拦截。
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

const MAX_BODY: usize = 256 * 1024;

#[derive(Debug, Clone, Deserialize)]
pub struct Model {
    pub dim: usize,
    #[serde(default)]
    pub bias: f64,
    #[serde(default)]
    pub weights: Vec<f64>,
    #[serde(default)]
    pub version: String,
    #[serde(default, rename = "hash_mode")]
    pub hash_mode: String,
    #[serde(default)]
    pub threshold: f64,
    #[serde(default)]
    pub notes: String,
}

#[derive(Debug, Clone, Default)]
pub struct Score {
    pub score: f64,
    pub model: String,
    pub reasons: Vec<String>,
}

impl Model {
    pub fn load(path: &str) -> Result<Model, String> {
        if path.is_empty() {
            return Err("empty model path".into());
        }
        let raw = fs::read(path).map_err(|e| e.to_string())?;
        let mut m: Model = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
        if m.dim < 32 || m.dim > 65536 || m.weights.len() != m.dim {
            return Err(format!(
                "invalid latent model dim={} weights={}",
                m.dim,
                m.weights.len()
            ));
        }
        if m.hash_mode.is_empty() && m.version == "latent-v2" {
            m.hash_mode = "signed2".into();
        }
        Ok(m)
    }

    pub fn score(&self, raw_url: &str, body: &[u8]) -> Score {
        let keys = feature_keys(raw_url, body);
        let mut total = self.bias;
        let mut contribs: Vec<(&str, f64)> = Vec::with_capacity(keys.len());
        for k in &keys {
            let (idx, sign) = hash_feature(k, self.dim, &self.hash_mode);
            let w = self.weights[idx] * sign;
            total += w;
            contribs.push((k.as_str(), w));
        }
        let score = sigmoid(total);
        let reasons = if score >= 0.50 {
            top_features(&contribs, 4)
        } else {
            Vec::new()
        };
        Score {
            score,
            model: model_name(&self.version),
            reasons,
        }
    }
}

/// Store 负责 30 秒节流的 mtime 热加载，替换模型文件后无需重启边缘。
pub struct Store {
    path: String,
    model: Mutex<Option<Model>>,
    last_check: AtomicU64,
    last_mod: AtomicU64,
    last_size: AtomicU64,
    error: Mutex<String>,
    reloads: AtomicU64,
    seen: Mutex<BTreeMap<String, u64>>,
}

fn now_nanos() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

impl Store {
    pub fn new(path: &str) -> Store {
        let s = Store {
            path: path.to_string(),
            model: Mutex::new(None),
            last_check: AtomicU64::new(0),
            last_mod: AtomicU64::new(0),
            last_size: AtomicU64::new(0),
            error: Mutex::new(String::new()),
            reloads: AtomicU64::new(0),
            seen: Mutex::new(BTreeMap::new()),
        };
        s.reload(true);
        s
    }

    pub fn reload(&self, force: bool) {
        if self.path.is_empty() {
            return;
        }
        let now = now_nanos();
        let last = self.last_check.load(Ordering::Relaxed);
        if !force && now.saturating_sub(last) < 30 * 1_000_000_000 {
            return;
        }
        self.last_check.store(now, Ordering::Relaxed);
        let meta = fs::metadata(&self.path);
        let (mod_t, size) = match meta {
            Ok(m) => (
                m.modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos() as u64)
                    .unwrap_or(0),
                m.len(),
            ),
            Err(_) => {
                *self.model.lock().unwrap() = None;
                *self.error.lock().unwrap() = "model not found".into();
                return;
            }
        };
        if !force
            && mod_t == self.last_mod.load(Ordering::Relaxed)
            && size == self.last_size.load(Ordering::Relaxed)
        {
            return;
        }
        match Model::load(&self.path) {
            Ok(m) => {
                *self.model.lock().unwrap() = Some(m);
                self.last_mod.store(mod_t, Ordering::Relaxed);
                self.last_size.store(size, Ordering::Relaxed);
                *self.error.lock().unwrap() = String::new();
                self.reloads.fetch_add(1, Ordering::Relaxed);
            }
            Err(e) => *self.error.lock().unwrap() = e,
        }
    }

    pub fn ready(&self) -> bool {
        self.model.lock().unwrap().is_some()
    }

    pub fn version(&self) -> String {
        self.model
            .lock()
            .unwrap()
            .as_ref()
            .map(|m| m.version.clone())
            .unwrap_or_default()
    }

    pub fn dim(&self) -> usize {
        self.model
            .lock()
            .unwrap()
            .as_ref()
            .map(|m| m.dim)
            .unwrap_or(0)
    }

    pub fn reloads(&self) -> u64 {
        self.reloads.load(Ordering::Relaxed)
    }

    pub fn error(&self) -> String {
        self.error.lock().unwrap().clone()
    }

    pub fn score(&self, raw_url: &str, body: &[u8]) -> Score {
        if looks_like_filter_list(body) {
            return Score {
                score: 0.0,
                model: "latent-filter-list".into(),
                reasons: Vec::new(),
            };
        }
        self.reload(false);
        let cached = self.model.lock().unwrap().clone();
        if let Some(m) = cached {
            return m.score(raw_url, body);
        }
        heuristic(raw_url, body)
    }

    /// 同 host+path 10 分钟内只上报一次，避免单个页面反复刷候选。
    pub fn should_report(&self, host: &str, path: &str) -> bool {
        let key = format!("{}|{}", host.to_ascii_lowercase(), path);
        let now = now_nanos();
        let mut seen = self.seen.lock().unwrap();
        // 主动收敛：以前只在 len>2048 时顺带清理，且只在插入路径上触发；
        // 低流量时长尾条目会一直留着。现在到 1024 就先按 30 分钟窗口扫一遍。
        if seen.len() >= 1024 {
            seen.retain(|_, t| now.saturating_sub(*t) < 1800 * 1_000_000_000);
        }
        if let Some(last) = seen.get(&key) {
            if now.saturating_sub(*last) < 600 * 1_000_000_000 {
                return false;
            }
        }
        seen.insert(key, now);
        true
    }
}

static SHARED: OnceLock<Store> = OnceLock::new();

/// 进程内共享同一份模型（H1/H2 与 H3 路径共用），避免重复解析 JSON。
pub fn shared(path: &str) -> &'static Store {
    SHARED.get_or_init(|| Store::new(path))
}

fn looks_like_filter_list(body: &[u8]) -> bool {
    if body.len() < 64 {
        return false;
    }
    let head = &body[..body.len().min(MAX_BODY)];
    let s = head.to_ascii_lowercase();
    let s = String::from_utf8_lossy(&s);
    if s.contains("[adblock") {
        return true;
    }
    if s.contains("! title:") && (s.matches("||").count() >= 3 || s.matches("##").count() >= 2) {
        return true;
    }
    false
}

fn heuristic(raw_url: &str, body: &[u8]) -> Score {
    let (host, path, query_keys) = split_url(raw_url);
    let u = (host + &path).to_ascii_lowercase();
    let mut score = 0.0f64;
    let mut hits: Vec<String> = Vec::new();
    for kw in [
        "/ads/", "/ad/", "adserver", "advert", "banner", "sponsor", "promo", "preroll",
        "midroll", "vast", "doubleclick", "adslot", "adunit",
    ] {
        if u.contains(kw) {
            score += 0.12;
            hits.push(kw.to_string());
        }
    }
    for k in &query_keys {
        match k.as_str() {
            "ad" | "ads" | "adid" | "adslot" | "adunit" | "promo" | "sponsor" => {
                score += 0.10;
                hits.push(format!("q:{k}"));
            }
            _ => {}
        }
    }
    let head = &body[..body.len().min(MAX_BODY)];
    let b = String::from_utf8_lossy(&head.to_ascii_lowercase()).to_string();
    for kw in [
        "adsbygoogle", "googletag", "ima3", "vast", "preroll", "adunit", "adslot",
        "sponsored", "doubleclick", "prebid", "pbjs", "criteo",
    ] {
        if b.contains(kw) {
            score += 0.10;
            hits.push(kw.to_string());
        }
    }
    let score = sigmoid(score - 0.35);
    if score < 0.60 {
        hits.clear();
    }
    Score {
        score,
        model: "latent-heuristic".into(),
        reasons: hits,
    }
}

/// 训练器与线上共用的唯一特征定义（与 Go FeatureKeys 一一对应）。
pub fn feature_keys(raw_url: &str, body: &[u8]) -> Vec<String> {
    let (host, path, query_keys) = split_url(raw_url);
    let norm_path = normalize_path(&path);
    let mut out: Vec<String> = Vec::with_capacity(96);

    if !host.is_empty() {
        out.push(format!("h:{host}"));
        let labels: Vec<&str> = host.split('.').collect();
        if labels.len() >= 2 {
            out.push(format!("hs:{}", labels[labels.len() - 2..].join(".")));
        }
        if labels.len() >= 3 {
            out.push(format!("h3:{}", labels[labels.len() - 3..].join(".")));
        }
    }

    let mut base = format!("{host}|{norm_path}");
    if base.len() > 512 {
        base.truncate(512);
    }
    let bytes = base.as_bytes();
    for n in [3usize, 4usize] {
        if bytes.len() >= n {
            for i in 0..=(bytes.len() - n) {
                out.push(format!("u{n}:{}", String::from_utf8_lossy(&bytes[i..i + n])));
            }
        }
    }
    for seg in norm_path.trim_matches('/').split('/') {
        if (2..=64).contains(&seg.len()) {
            out.push(format!("p:{seg}"));
        }
    }
    for k in &query_keys {
        if (2..=32).contains(&k.len()) {
            out.push(format!("q:{k}"));
        }
    }

    let head = &body[..body.len().min(MAX_BODY)];
    let b = String::from_utf8_lossy(&head.to_ascii_lowercase()).to_string();
    for kw in [
        "adsbygoogle", "googletag", "ima3", "vast", "preroll", "midroll", "adslot",
        "adunit", "sponsored", "doubleclick", "prebid", "pbjs", "criteo", "taboola",
        "outbrain", "adnxs", "adform", "adroll", "moat", "adrequest", "advert",
        "banner", "sponsor", "promo",
    ] {
        let n = b.matches(kw).count();
        if n > 0 {
            out.push(format!("b:{kw}"));
            out.push(format!("bc:{kw}:{}", bucket(n)));
        }
    }
    for kw in [
        "eval(", "atob(", "fromcharcode", "document.write", "unescape(", "new function",
        "settimeout(",
    ] {
        if b.contains(kw) {
            out.push(format!("js:{kw}"));
        }
    }
    for kw in [
        "<script", "<iframe", "<ins", "data-ad", "ad-slot", "ad-container", "class=\"ad",
        "id=\"ad",
    ] {
        if b.contains(kw) {
            out.push(format!("s:{kw}"));
        }
    }
    out.push(format!("s:scripts={}", bucket(b.matches("<script").count())));
    out.push(format!("s:iframes={}", bucket(b.matches("<iframe").count())));
    out.push(format!(
        "s:ads={}",
        bucket(
            b.matches("data-ad").count()
                + b.matches("ad-slot").count()
                + b.matches("ad-container").count()
        )
    ));
    out
}

/// 与 Go `url.URL.Hostname()` 同口径：剥掉 `:port`，IPv6 只取中括号内的地址。
fn strip_port(authority: &str) -> &str {
    if let Some(rest) = authority.strip_prefix('[') {
        // [::1]:443 / [::1] → ::1
        return match rest.find(']') {
            Some(i) => &rest[..i],
            None => authority,
        };
    }
    match authority.rsplit_once(':') {
        // 只有 `:` 之后全是数字才当端口，避免把 IPv6 字面量或怪字符切断。
        Some((host, port)) if !host.is_empty() && !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => host,
        _ => authority,
    }
}

fn split_url(raw_url: &str) -> (String, String, Vec<String>) {
    let lower = raw_url.trim().to_ascii_lowercase();
    let rest = match lower.find("://") {
        Some(p) => &lower[p + 3..],
        None => lower.as_str(),
    };
    let (authority, tail) = match rest.find('/') {
        Some(p) => (&rest[..p], &rest[p..]),
        None => (rest, "/"),
    };
    let host = strip_port(authority.split('@').next_back().unwrap_or(authority))
        .trim_end_matches('.')
        .to_string();
    let tail = match tail.find('#') {
        Some(p) => &tail[..p],
        None => tail,
    };
    let (path, query) = match tail.find('?') {
        Some(p) => (&tail[..p], &tail[p + 1..]),
        None => (tail, ""),
    };
    let mut keys: Vec<String> = query
        .split('&')
        .filter(|kv| !kv.is_empty())
        .map(|kv| kv.split('=').next().unwrap_or("").to_ascii_lowercase())
        .filter(|k| !k.is_empty())
        .collect();
    keys.sort();
    let path = if path.is_empty() { "/".to_string() } else { path.to_string() };
    (host, path, keys)
}

fn normalize_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut last_hash = false;
    for ch in path.chars() {
        if ch.is_ascii_digit() {
            if !last_hash {
                out.push('#');
                last_hash = true;
            }
        } else {
            out.push(ch);
            last_hash = false;
        }
    }
    out.to_ascii_lowercase()
}

fn top_features(cs: &[(&str, f64)], n: usize) -> Vec<String> {
    let mut items: Vec<&(&str, f64)> = cs.iter().collect();
    items.sort_by(|a, b| {
        b.1.abs()
            .partial_cmp(&a.1.abs())
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.0.cmp(b.0))
    });
    let mut out = Vec::with_capacity(n);
    for c in items {
        if out.len() >= n {
            break;
        }
        if c.1 > 0.0 {
            out.push(format!("{}({:+.2})", c.0, c.1));
        }
    }
    out
}

fn bucket(n: usize) -> &'static str {
    match n {
        0 => "0",
        1..=4 => "1",
        5..=14 => "2",
        15..=39 => "3",
        _ => "4",
    }
}

fn normalize_hash_mode(mode: &str) -> &'static str {
    match mode.trim().to_ascii_lowercase().as_str() {
        "signed" | "signed2" => "signed2",
        _ => "unsigned",
    }
}

pub fn hash_feature(s: &str, dim: usize, mode: &str) -> (usize, f64) {
    if dim == 0 {
        return (0, 1.0);
    }
    let v = fnv32(s);
    if normalize_hash_mode(mode) == "unsigned" {
        return ((v % dim as u32) as usize, 1.0);
    }
    let idx = ((v >> 1) % dim as u32) as usize;
    (idx, if v & 1 != 0 { -1.0 } else { 1.0 })
}

fn model_name(v: &str) -> String {
    if v.is_empty() {
        return "latent-v1".into();
    }
    if v.to_ascii_lowercase().starts_with("latent-") {
        return v.to_string();
    }
    format!("latent-{v}")
}

fn sigmoid(x: f64) -> f64 {
    if x < -30.0 {
        return 0.0;
    }
    if x > 30.0 {
        return 1.0;
    }
    1.0 / (1.0 + (-x).exp())
}

fn fnv32(s: &str) -> u32 {
    let mut h: u32 = 0x811c9dc5;
    for b in s.as_bytes() {
        h ^= *b as u32;
        h = h.wrapping_mul(0x01000193);
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_is_stable_and_signed() {
        let (i, s) = hash_feature("h:example.com", 1024, "signed2");
        assert!(i < 1024);
        assert!(s == 1.0 || s == -1.0);
        let (i2, _) = hash_feature("h:example.com", 1024, "unsigned");
        assert!(i2 < 1024);
    }

    #[test]
    fn path_digits_collapse() {
        assert_eq!(normalize_path("/video/123456.html"), "/video/#.html");
        assert_eq!(normalize_path("/A/B"), "/a/b");
    }

    #[test]
    fn filter_list_not_scored() {
        let body = b"! Title: Test\n[Adblock Plus 2.0]\n||ads.example.com^\n||x.com^\n||y.com^\n##.ad\n##.ads\n";
        assert!(looks_like_filter_list(body));
        let st = Store::new("/nonexistent-latent.json");
        assert_eq!(st.score("/list.txt", body).score, 0.0);
    }

    #[test]
    fn heuristic_flags_ad_page() {
        let body = b"<html><script>googletag.defineSlot('/adunit/x')</script><ins data-ad-slot='1'></ins><script src='https://ads.example.com/vast'></script><script src='https://securepubads.g.doubleclick.net/tag/js/gpt.js'></script></html>";
        let st = heuristic("https://example.com/news/ad/banner?ad=1", body);
        assert!(st.score > 0.5, "score={}", st.score);
        // 与 Go 一致：只有分数 >= 0.60 才回填 reasons，这里只校验模型名。
        assert_eq!(st.model, "latent-heuristic");
    }

    #[test]
    fn url_split_keeps_query_keys() {
        let (host, path, keys) = split_url("HTTPS://Example.COM/A/B?Z=1&ad=2");
        assert_eq!(host, "example.com");
        assert_eq!(path, "/a/b");
        assert_eq!(keys, vec!["ad".to_string(), "z".to_string()]);
    }

    #[test]
    fn url_split_strips_port_like_go_hostname() {
        // Go 端用 u.Hostname()，端口必须剥掉，否则 h:/hs: 特征桶两端不一致。
        assert_eq!(split_url("http://a.example.com:8080/x").0, "a.example.com");
        assert_eq!(split_url("http://a.example.com:8080").0, "a.example.com");
        assert_eq!(split_url("http://user:pw@a.example.com:80/x").0, "a.example.com");
        assert_eq!(split_url("http://[::1]:8080/x").0, "::1");
        assert_eq!(split_url("http://[::1]/x").0, "::1");
        // 非端口形态不误切
        assert_eq!(split_url("http://a.example.com/x").0, "a.example.com");
    }

    #[test]
    fn dedupe_window() {
        let st = Store::new("/nonexistent-latent.json");
        assert!(st.should_report("a.com", "/x"));
        assert!(!st.should_report("a.com", "/x"));
        assert!(st.should_report("a.com", "/y"));
    }
}
