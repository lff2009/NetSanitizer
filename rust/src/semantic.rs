//! 第二引擎：内容层 JSON 语义过滤。
//!
//! 对齐 Go 版 `internal/semantic`：
//! - 站点白名单（含 `*`），按域名后缀启用；
//! - 内置强规则：`is_ad` / `goto=ad` / `ad_info` 等对象整条删除；
//! - 自定义规则：site + match 路径 + drop/remove；
//! - 线性评分：默认权重、站点阈值、shadow/enforce 两种模式。

use std::collections::{HashMap, HashSet};

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::network::host_suffixes;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomRule {
    #[serde(default)]
    pub site: String,
    #[serde(default, rename = "match")]
    pub match_: HashMap<String, Value>,
    #[serde(default)]
    pub drop: bool,
    #[serde(default)]
    pub remove: Vec<String>,
    #[serde(default)]
    pub set: HashMap<String, Value>,
}

#[derive(Debug, Clone)]
struct Cond {
    path: String,
    vals: Vec<Value>,
    re: Option<Regex>,
    any: bool,
}

#[derive(Debug, Clone)]
struct CompiledRule {
    site: String,
    conds: Vec<Cond>,
    drop: bool,
    remove: Vec<String>,
    set: HashMap<String, Value>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Candidate {
    pub path: String,
    pub score: f64,
    pub reasons: Vec<String>,
    pub action: String,
}

#[derive(Debug, Clone, Default)]
pub struct RewriteResult {
    pub body: Vec<u8>,
    pub dropped: usize,
    pub changed: bool,
    pub candidates: Vec<Candidate>,
    // 与 Go 版语义统计对齐：即使没有候选，也要能区分“没有扫描到对象”
    // 和“扫描了但最高分未过阈值”。
    pub scanned: usize,
    pub max_score: f64,
    pub top_path: String,
    pub top_reasons: Vec<String>,
    pub threshold: f64,
    // 打分器实际参与度：scored=跑过模型的对象数，model_hits=越过阈值的数量。
    pub model_scored: usize,
    pub model_hits: usize,
    // 提前返回原因：prescreen=字节预筛没有广告特征、disabled=站点未启用、
    // empty=空响应、oversize=超过体积上限、decode=JSON 解析失败。
    // 空字符串表示真正进入了评分流程，界面上靠它区分“扫了没命中”和“没扫”。
    pub skip: String,
}

#[derive(Debug, Clone, Default)]
struct ScanTrace {
    objects: usize,
    max_score: f64,
    top_path: String,
    top_reasons: Vec<String>,
    // 模型打分的可观测计数：scored 是真正跑过线性模型的对象数，hits 是其中
    // 分数越过阈值的数量。只看 dropped 无法区分「模型没工作」和「模型判了不合格」。
    model_scored: usize,
    model_hits: usize,
}

impl ScanTrace {
    fn note(&mut self, score: f64, path: &str, reasons: &[String]) {
        if score > self.max_score {
            self.max_score = score;
            self.top_path = path.to_string();
            self.top_reasons = reasons.to_vec();
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScoreMode {
    Shadow,
    Enforce,
}

impl ScoreMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Shadow => "shadow",
            Self::Enforce => "enforce",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScoreLevel {
    Conservative,
    Standard,
    Enhanced,
    Aggressive,
}

impl ScoreLevel {
    pub fn offset(self) -> f64 {
        match self {
            Self::Conservative => 0.05,
            Self::Enhanced => -0.08,
            Self::Aggressive => -0.15,
            Self::Standard => 0.0,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Conservative => "conservative",
            Self::Standard => "standard",
            Self::Enhanced => "enhanced",
            Self::Aggressive => "aggressive",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinearModel {
    #[serde(default)]
    pub bias: f64,
    #[serde(default)]
    pub weights: HashMap<String, f64>,
}

impl Default for LinearModel {
    fn default() -> Self {
        let mut weights = HashMap::new();
        for (k, v) in [
            ("f:is_ad", 5.0),
            ("f:is_ad_loc", 4.0),
            ("f:cm_mark", 4.0),
            ("f:card_type_ad", 3.5),
            ("f:cardType_ad", 3.5),
            ("f:card_goto_ad", 3.0),
            ("f:cardGoto_ad", 3.0),
            ("x:idx0", 0.8),
            ("x:top3", 0.3),
            ("c:zh_ad", 2.5),
            ("f:is_advertising", 4.5),
            ("f:is_advertisement", 4.5),
            ("f:is_native_ad", 4.0),
            ("f:native_ad", 3.5),
            ("f:ad_break", 3.5),
            ("f:ad_break_id", 3.0),
            ("f:ad_slot_id", 3.0),
            ("f:ad_source", 3.0),
            ("f:adserver", 3.0),
            ("f:advertiser", 3.0),
            ("f:sponsor_id", 3.0),
            ("f:promotion_id", 3.0),
            ("f:is_sponsored", 5.0),
            ("f:sponsored", 4.0),
            ("f:is_promoted", 4.0),
            ("f:is_advert", 4.0),
            ("f:goto_ad", 5.0),
            ("f:ad_type", 3.0),
            ("f:ad_info", 4.0),
            ("f:ad_id", 2.0),
            ("f:creative_id", 2.0),
            ("f:impression_id", 2.0),
            ("c:creative_impression", 3.0),
            ("c:ad_ids", 4.0),
            ("k:ad", 2.0),
            ("k:ads", 2.0),
            ("k:advert", 2.0),
            ("k:advertising", 2.5),
            ("k:advertisement", 2.5),
            ("k:adserver", 2.5),
            ("k:adslot", 2.5),
            ("k:adunit", 2.5),
            ("k:adbreak", 2.5),
            ("k:native", 1.5),
            ("k:promotion", 1.5),
            ("k:promo", 1.5),
            ("k:sponsor", 2.0),
            ("k:sponsored", 2.0),
            ("k:promoted", 2.0),
            ("k:creative", 1.5),
            ("k:impression", 1.5),
            ("k:campaign", 1.5),
            ("k:commercial", 2.0),
            ("k:monet", 1.5),
            ("k:prebid", 2.0),
            ("k:vast", 2.0),
            ("v:ad", 1.5),
            ("v:vast", 2.0),
            ("v:prebid", 2.0),
            ("v:click", 1.0),
            ("v:track", 1.0),
            ("v:impression", 1.5),
            ("v:sponsor", 1.5),
            ("v:promo", 1.0),
            ("p:ad", 1.5),
            ("p:ads", 1.5),
            ("p:sponsor", 1.5),
            ("p:promoted", 1.5),
            ("p:creative", 1.0),
            ("p:impression", 1.0),
            ("g:stock", -5.0),
            ("g:live", -3.0),
            ("g:vip", -3.0),
            ("g:paid", -3.0),
            ("g:official", -3.0),
            ("g:search", -3.5),
            ("g:article", -4.0),
            ("g:comment", -3.5),
            ("g:detail", -3.0),
            ("g:product", -3.0),
            ("g:video", -3.0),
            ("p:search", -3.0),
            ("p:article", -3.0),
            ("p:detail", -2.0),
            ("p:comment", -2.0),
            ("p:product", -2.0),
        ] {
            weights.insert(k.to_string(), v);
        }
        Self {
            // bias 必须和阈值自洽：0.85 对应 logit≈1.73，若 bias 取 -4，
            // 单个 is_ad(5.0) 只能得到 1.0（sigmoid 0.73，永远过不了阈值），
            // 线性模型实际等于被关死，删除全靠 strong:ad_item 兜底。
            // -2.5 下 is_ad 得 2.5（0.92，达标），而单个 k:ad(2.0) 只得 -0.5
            // （0.38，不达标），弱特征仍不会单独触发。
            bias: -2.5,
            weights,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ScorerConfig {
    pub mode: ScoreMode,
    pub level: ScoreLevel,
    pub threshold: f64,
    pub sites: HashMap<String, f64>,
    pub site_modes: HashMap<String, ScoreMode>,
    pub model: LinearModel,
}

impl Default for ScorerConfig {
    fn default() -> Self {
        Self {
            mode: ScoreMode::Shadow,
            level: ScoreLevel::Standard,
            threshold: 0.85,
            sites: HashMap::new(),
            site_modes: HashMap::new(),
            model: LinearModel::default(),
        }
    }
}

impl ScorerConfig {
    pub fn threshold_for(&self, host: &str) -> f64 {
        for suf in host_suffixes(&host.to_ascii_lowercase()) {
            if let Some(v) = self.sites.get(suf) {
                return *v;
            }
        }
        self.threshold
    }

    /// 站点级 shadow/enforce 覆盖；未列出的站点沿用全局模式。
    pub fn set_site_modes(&mut self, spec: &str) {
        self.site_modes.clear();
        for part in spec.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let Some(eq) = part.rfind('=') else { continue };
            let host = part[..eq].trim().trim_matches('.').to_ascii_lowercase();
            let mode = match part[eq + 1..].trim().to_ascii_lowercase().as_str() {
                "enforce" => ScoreMode::Enforce,
                "shadow" => ScoreMode::Shadow,
                _ => continue,
            };
            if !host.is_empty() {
                self.site_modes.insert(host, mode);
            }
        }
    }

    pub fn mode_for(&self, host: &str) -> ScoreMode {
        for suf in host_suffixes(&host.to_ascii_lowercase()) {
            if let Some(mode) = self.site_modes.get(suf) {
                return *mode;
            }
        }
        self.mode
    }

    pub fn score(&self, m: &Map<String, Value>, host: &str, path: &str) -> (f64, Vec<String>) {
        let features = self.features(m, host, path);
        let mut sum = self.model.bias;
        let mut used: Vec<(String, f64)> = Vec::new();
        for name in &features {
            if let Some(w) = self.model.weights.get(name) {
                if *w != 0.0 {
                    sum += *w;
                    used.push((name.clone(), *w));
                }
            }
        }
        used.sort_by(|a, b| b.1.abs().partial_cmp(&a.1.abs()).unwrap_or(std::cmp::Ordering::Equal));
        let reasons = used
            .iter()
            .take(6)
            .map(|(n, w)| {
                if *w < 0.0 {
                    format!("{n}{w:.1}")
                } else {
                    format!("{n}+{w:.1}")
                }
            })
            .collect();
        (sigmoid(sum), reasons)
    }

    fn features(&self, m: &Map<String, Value>, host: &str, path: &str) -> HashSet<String> {
        let mut f = HashSet::new();
        for k in [
            "is_ad",
            "is_ad_loc",
            "is_advertising",
            "is_advertisement",
            "is_native_ad",
            "native_ad",
            "is_sponsored",
            "sponsored",
            "is_promoted",
            "is_advert",
            "is_commercial",
        ] {
            if m.get(k).map(truthy).unwrap_or(false) {
                f.insert(format!("f:{k}"));
            }
        }
        if let Some(Value::String(g)) = m.get("goto") {
            if matches!(
                g.to_ascii_lowercase().as_str(),
                "ad" | "ads" | "cm" | "ad_goods" | "promotion" | "promoted"
            ) {
                f.insert("f:goto_ad".into());
            }
        }
        if m.get("ad_type").map(non_empty).unwrap_or(false) {
            f.insert("f:ad_type".into());
        }
        if cm_mark_positive(m) {
            f.insert("f:cm_mark".into());
        }
        for k in ["card_type", "cardType", "card_goto", "cardGoto"] {
            if let Some(Value::String(s)) = m.get(k) {
                if is_ad_card_value(s) {
                    f.insert(format!("f:{k}_ad"));
                }
            }
        }
        if let Some(idx) = array_index(path) {
            if idx == 0 {
                f.insert("x:idx0".into());
            }
            if idx < 3 {
                f.insert("x:top3".into());
            }
        }
        if has_zh_ad_text(m) {
            f.insert("c:zh_ad".into());
        }
        for k in [
            "ad_info",
            "ad_callback",
            "ad_extra",
            "commercial_info",
            "ad_break",
            "ad_break_id",
            "ad_slot_id",
            "ad_source",
            "adserver",
            "advertiser",
            "sponsor_id",
            "promotion_id",
        ] {
            if m.get(k).map(non_empty).unwrap_or(false) {
                f.insert(format!("f:{k}"));
            }
        }
        for k in ["ad_id", "creative_id", "impression_id"] {
            if m.get(k).map(non_empty).unwrap_or(false) {
                f.insert(format!("f:{k}"));
            }
        }
        if f.contains("f:creative_id") && f.contains("f:impression_id") {
            f.insert("c:creative_impression".into());
        }
        if f.contains("f:ad_id") && f.contains("f:creative_id") && f.contains("f:impression_id") {
            f.insert("c:ad_ids".into());
        }
        for (k, v) in m {
            for tok in key_tokens(k) {
                f.insert(format!("k:{tok}"));
            }
            if let Value::String(s) = v {
                if !s.is_empty() && s.len() <= 2048 {
                    for tok in value_tokens(s) {
                        f.insert(format!("v:{tok}"));
                    }
                }
            }
        }
        for tok in path_tokens(path) {
            f.insert(format!("p:{tok}"));
        }
        for (key, guard) in [
            ("is_stock", "stock"),
            ("is_live", "live"),
            ("is_vip", "vip"),
            ("is_paid", "paid"),
            ("is_official", "official"),
            ("is_search", "search"),
            ("is_article", "article"),
            ("is_comment", "comment"),
            ("is_detail", "detail"),
            ("is_product", "product"),
            ("is_video", "video"),
        ] {
            if m.get(key).map(truthy).unwrap_or(false) {
                f.insert(format!("g:{guard}"));
            }
        }
        let _ = host;
        f
    }
}

fn sigmoid(x: f64) -> f64 {
    if x < -20.0 {
        return 0.0;
    }
    if x > 20.0 {
        return 1.0;
    }
    1.0 / (1.0 + (-x).exp())
}

fn split_tokens(s: &str) -> Vec<String> {
    s.split_whitespace()
        .filter(|p| p.len() >= 2 && p.len() <= 40)
        .map(|p| p.to_ascii_lowercase())
        .collect()
}

fn key_tokens(k: &str) -> Vec<String> {
    let mut out = String::new();
    for (i, c) in k.chars().enumerate() {
        if c == '_' || c == '-' || c == '.' || c == ' ' {
            out.push(' ');
            continue;
        }
        if i > 0 && c.is_ascii_uppercase() {
            let prev = k.as_bytes()[i - 1] as char;
            if prev.is_ascii_lowercase() || prev.is_ascii_digit() {
                out.push(' ');
            }
        }
        out.push(c);
    }
    split_tokens(&out)
}

fn value_tokens(v: &str) -> Vec<String> {
    let mut out = String::new();
    for c in v.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c);
        } else {
            out.push(' ');
        }
    }
    split_tokens(&out)
}

fn path_tokens(p: &str) -> Vec<String> {
    let p = p.replace(['[', ']', '_', '-'], ".");
    let mut norm = String::new();
    let mut in_digit = false;
    for c in p.chars() {
        if c.is_ascii_digit() {
            if !in_digit {
                norm.push('#');
                in_digit = true;
            }
        } else {
            in_digit = false;
            norm.push(c);
        }
    }
    split_tokens(&norm)
}

pub struct SemanticEngine {
    sites: HashSet<String>,
    all: bool,
    custom: Vec<CompiledRule>,
    custom_by_site: HashMap<String, Vec<CompiledRule>>,
    custom_all: Vec<CompiledRule>,
    custom_markers: Vec<String>,
    custom_always: bool,
    pub scorer: Option<ScorerConfig>,
}

impl Default for SemanticEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl SemanticEngine {
    pub fn new() -> Self {
        Self {
            sites: HashSet::new(),
            all: false,
            custom: Vec::new(),
            custom_by_site: HashMap::new(),
            custom_all: Vec::new(),
            custom_markers: Vec::new(),
            custom_always: false,
            scorer: None,
        }
    }

    pub fn configured(
        hosts: &[String],
        mode: &str,
        threshold: f64,
        site_spec: &str,
        level: &str,
        model: Option<LinearModel>,
    ) -> Self {
        let mut e = Self::new();
        for h in hosts {
            let h = h
                .trim()
                .trim_start_matches("*.")
                .trim_matches('.')
                .to_ascii_lowercase();
            if h.is_empty() {
                continue;
            }
            if h == "*" {
                e.all = true;
            } else {
                e.sites.insert(h);
            }
        }
        let mode = if mode == "enforce" {
            ScoreMode::Enforce
        } else {
            ScoreMode::Shadow
        };
        let level = match level.to_ascii_lowercase().as_str() {
            "conservative" => ScoreLevel::Conservative,
            "enhanced" => ScoreLevel::Enhanced,
            "aggressive" => ScoreLevel::Aggressive,
            _ => ScoreLevel::Standard,
        };
        let mut threshold = if threshold <= 0.0 || threshold > 0.99 {
            0.85
        } else {
            threshold
        };
        threshold = (threshold + level.offset()).clamp(0.10, 0.99);
        let mut sites = HashMap::new();
        for part in site_spec.split(',') {
            let part = part.trim();
            if let Some(eq) = part.rfind('=') {
                let host = part[..eq].trim().trim_matches('.').to_ascii_lowercase();
                if let Ok(v) = part[eq + 1..].trim().parse::<f64>() {
                    if v > 0.0 && v <= 0.99 {
                        sites.insert(host, v);
                    }
                }
            }
        }
        e.scorer = Some(ScorerConfig {
            mode,
            level,
            threshold,
            sites,
            site_modes: HashMap::new(),
            model: model.unwrap_or_default(),
        });
        e
    }

    pub fn set_site_modes(&mut self, spec: &str) {
        if let Some(sc) = self.scorer.as_mut() {
            sc.set_site_modes(spec);
        }
    }

    pub fn enabled(&self, host: &str) -> bool {        if self.all {
            return true;
        }
        if self.sites.is_empty() && self.custom.is_empty() {
            return false;
        }
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        for suf in host_suffixes(&host) {
            if self.sites.contains(suf) {
                return true;
            }
        }
        self.custom_enabled(&host)
    }

    /// 编译并原子替换自定义规则；任何错误保持旧规则不变。
    pub fn load_custom(&mut self, rules: &[CustomRule]) -> Result<(), String> {
        let compiled = compile_rules(rules)?;
        self.custom = compiled;
        self.rebuild_custom();
        Ok(())
    }

    pub fn load_custom_json(&mut self, data: &[u8]) -> Result<(), String> {
        let rules: Vec<CustomRule> =
            serde_json::from_slice(data).map_err(|e| format!("JSON 格式错误: {e}"))?;
        self.load_custom(&rules)
    }

    fn rebuild_custom(&mut self) {
        self.custom_by_site.clear();
        self.custom_all.clear();
        self.custom_markers.clear();
        self.custom_always = false;
        for r in &self.custom {
            if r.conds.is_empty() {
                self.custom_always = true;
            }
            for c in &r.conds {
                let field = c.path.split('.').next().unwrap_or("");
                let marker = format!("\"{field}\"");
                if !self.custom_markers.contains(&marker) {
                    self.custom_markers.push(marker);
                }
            }
            if r.site == "*" {
                self.custom_all.push(r.clone());
            } else {
                self.custom_by_site
                    .entry(r.site.clone())
                    .or_default()
                    .push(r.clone());
            }
        }
    }

    fn custom_enabled(&self, host: &str) -> bool {
        if !self.custom_all.is_empty() {
            return true;
        }
        host_suffixes(host)
            .any(|s| self.custom_by_site.get(s).map(|v| !v.is_empty()).unwrap_or(false))
    }

    fn may_contain_custom(&self, body: &[u8]) -> bool {
        if self.custom_always {
            return true;
        }
        self.custom_markers
            .iter()
            .any(|m| body.windows(m.len()).any(|w| w == m.as_bytes()))
    }

    pub fn rewrite_json(&self, host: &str, body: &[u8]) -> RewriteResult {
        self.rewrite(host, body)
    }

    pub fn rewrite(&self, host: &str, body: &[u8]) -> RewriteResult {
        let mut res = RewriteResult::default();
        // 排障开关：存在 /tmp/netsanitizer-sem-dump.on 时，把指定站点的原始响应体落盘，
        // 用于定位真实的广告字段（默认关闭，不影响热路径）。放在体积门槛之前，
        // 超大响应也能采到，便于判断是不是被 512KB 上限截断。
        if host.contains("bilibili") && std::path::Path::new("/tmp/netsanitizer-sem-dump.on").exists() {
            let safe: String = host
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '.' { c } else { '_' })
                .collect();
            // 同一 host 会有推荐流/动态/播放器等多条响应，按时间戳分文件保留，
            // 否则最后一个响应会覆盖掉真正带广告的推荐流。
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let _ = std::fs::write(format!("/tmp/netsanitizer-dump-{safe}-{nanos}.json"), body);
            if let Ok(rd) = std::fs::read_dir("/tmp") {
                let mut names: Vec<String> = rd
                    .flatten()
                    .filter_map(|e| {
                        let n = e.file_name().to_string_lossy().into_owned();
                        if n.starts_with("netsanitizer-dump-") && n.ends_with(".json") { Some(n) } else { None }
                    })
                    .collect();
                if names.len() > 30 {
                    names.sort();
                    for n in &names[..names.len() - 30] {
                        let _ = std::fs::remove_file(format!("/tmp/{n}"));
                    }
                }
            }
        }
        if !self.enabled(host) || body.is_empty() || body.len() > 2048 * 1024 {
            res.skip = if !self.enabled(host) {
                "disabled".to_string()
            } else if body.is_empty() {
                "empty".to_string()
            } else {
                "oversize".to_string()
            };
            return res;
        }
        if !may_contain_ad(body) && !self.may_contain_custom(body) {
            res.skip = "prescreen".to_string();
            return res;
        }
        let Ok(mut doc) = sonic_rs::from_slice::<Value>(body) else {
            res.skip = "decode".to_string();
            return res;
        };
        let mut count = 0usize;
        let mut changed = false;
        let mut cands = Vec::new();
        let mut scan = ScanTrace::default();
        self.prune(&mut doc, host, "$", &mut count, &mut changed, &mut cands, &mut scan);
        res.candidates = cands;
        res.scanned = scan.objects;
        res.max_score = scan.max_score;
        res.top_path = scan.top_path;
        res.top_reasons = scan.top_reasons;
        res.threshold = self.scorer.as_ref().map(|s| s.threshold_for(host)).unwrap_or(0.85);
        res.model_scored = scan.model_scored;
        res.model_hits = scan.model_hits;
        if count == 0 && !changed {
            return res;
        }
        let Ok(out) = sonic_rs::to_vec(&doc) else {
            return res;
        };
        res.body = out;
        res.dropped = count;
        res.changed = true;
        res
    }

    fn prune(
        &self,
        v: &mut Value,
        host: &str,
        path: &str,
        removed: &mut usize,
        changed: &mut bool,
        cands: &mut Vec<Candidate>,
        scan: &mut ScanTrace,
    ) {
        match v {
            Value::Object(map) => {
                let mut ad_keys = Vec::new();
                for (k, child) in map.iter_mut() {
                    if is_ad_key(k) {
                        ad_keys.push(k.clone());
                        continue;
                    }
                    let child_path = format!("{path}.{k}");
                    self.prune(child, host, &child_path, removed, changed, cands, scan);
                }
                for k in ad_keys {
                    if map.remove(&k).is_some() {
                        *removed += 1;
                    }
                }
                let (_, remove, set) = self.custom_actions(host, map);
                for k in remove {
                    if map.remove(&k).is_some() {
                        *removed += 1;
                    }
                }
                // set 只改已经存在的字段，避免把规则字段注入到无关对象里。
                // 这样红果的 disable_insert_ad 开关可以生效，又不会改变服务端契约。
                for (k, want) in set {
                    if let Some(cur) = map.get_mut(&k) {
                        if cur != &want {
                            *cur = want;
                            *changed = true;
                        }
                    }
                }
            }
            Value::Array(arr) => {
                let mut out = Vec::with_capacity(arr.len());
                for (i, item) in arr.drain(..).enumerate() {
                    let child_path = format!("{path}[{i}]");
                    let mut drop = false;
                    let mut score = 0.0;
                    if let Value::Object(m) = &item {
                        scan.objects += 1;
                        let (custom_drop, _, _) = self.custom_actions(host, m);
                        let strong = custom_drop || is_ad_item(m);
                        // 先让模型打分，再叠加硬规则：顺序反过来的话，strong 分支
                        // 会先把 score 写成 1.0，top_score 永远等于 1，看不出线性
                        // 模型到底有没有在工作。
                        let mut model_hit = false;
                        let mut reasons: Vec<String> = Vec::new();
                        if let Some(sc) = &self.scorer {
                            let (s, r) = sc.score(m, host, &child_path);
                            score = s;
                            reasons = r;
                            scan.model_scored += 1;
                            scan.note(score, &child_path, &reasons);
                            if score >= sc.threshold_for(host) {
                                model_hit = true;
                                scan.model_hits += 1;
                                if !strong {
                                    cands.push(Candidate {
                                        path: child_path.clone(),
                                        score,
                                        reasons: reasons.clone(),
                                        action: if sc.mode_for(host) == ScoreMode::Enforce {
                                            "drop".into()
                                        } else {
                                            "shadow".into()
                                        },
                                    });
                                }
                                if sc.mode_for(host) == ScoreMode::Enforce {
                                    drop = true;
                                }
                            }
                        }
                        if strong {
                            drop = true;
                            let hard = if custom_drop {
                                "custom:drop".to_string()
                            } else {
                                "strong:ad_item".to_string()
                            };
                            if score == 0.0 {
                                // 没有打分器时保持旧口径：硬规则记 1.0。
                                score = 1.0;
                                scan.note(score, &child_path, &[hard.clone()]);
                            }
                            if !model_hit {
                                // 模型没命中才补硬规则候选，避免同一对象出现两条。
                                cands.push(Candidate {
                                    path: child_path.clone(),
                                    score,
                                    reasons: vec![hard],
                                    action: "drop".into(),
                                });
                            }
                        }
                    }
                    if drop {
                        *removed += 1;
                        continue;
                    }
                    let mut nv = item;
                    self.prune(&mut nv, host, &child_path, removed, changed, cands, scan);
                    out.push(nv);
                }
                *v = Value::Array(out);
            }
            _ => {}
        }
    }

    fn custom_actions(
        &self,
        host: &str,
        m: &Map<String, Value>,
    ) -> (bool, Vec<String>, HashMap<String, Value>) {
        let mut drop = false;
        let mut remove = Vec::new();
        let mut set = HashMap::new();
        let apply = |rules: &[CompiledRule],
                     drop: &mut bool,
                     remove: &mut Vec<String>,
                     set: &mut HashMap<String, Value>| {
            for r in rules {
                let ok = r.conds.iter().all(|c| {
                    field_value(m, &c.path)
                        .map(|v| cond_ok(v, c))
                        .unwrap_or(false)
                });
                if ok {
                    if r.drop {
                        *drop = true;
                    }
                    remove.extend(r.remove.iter().cloned());
                    for (k, v) in &r.set {
                        set.insert(k.clone(), v.clone());
                    }
                }
            }
        };
        apply(&self.custom_all, &mut drop, &mut remove, &mut set);
        for suf in host_suffixes(&host.to_ascii_lowercase()) {
            if let Some(list) = self.custom_by_site.get(suf) {
                apply(list, &mut drop, &mut remove, &mut set);
            }
        }
        (drop, remove, set)
    }
}

fn compile_rules(rules: &[CustomRule]) -> Result<Vec<CompiledRule>, String> {
    let mut out = Vec::with_capacity(rules.len());
    for (i, r) in rules.iter().enumerate() {
        let mut site = r.site.trim().trim_matches('.').to_ascii_lowercase();
        site = site.strip_prefix("*.").unwrap_or(&site).to_string();
        if site.is_empty() {
            site = "*".into();
        }
        if !r.drop && r.remove.is_empty() && r.set.is_empty() {
            return Err(format!(
                "第 {} 条规则没有动作：drop / remove / set 至少填一个",
                i + 1
            ));
        }
        if r.remove.iter().any(|k| k.trim().is_empty()) {
            return Err(format!("第 {} 条规则 remove 里有空字段", i + 1));
        }
        if r.set.keys().any(|k| k.trim().is_empty()) {
            return Err(format!("第 {} 条规则 set 里有空字段", i + 1));
        }
        let mut conds = Vec::new();
        for (path, v) in &r.match_ {
            let path = path.trim().to_string();
            if path.is_empty() {
                return Err(format!("第 {} 条规则 match 里有空字段名", i + 1));
            }
            let mut c = Cond {
                path,
                vals: Vec::new(),
                re: None,
                any: false,
            };
            match v {
                Value::String(s) if s.len() >= 2 && s.starts_with('/') && s.ends_with('/') => {
                    let expr = &s[1..s.len() - 1];
                    c.re = Some(
                        Regex::new(&format!("(?i){expr}"))
                            .map_err(|e| format!("第 {} 条规则 {} 的正则无效: {e}", i + 1, c.path))?,
                    );
                }
                Value::String(s) if s == "*" => c.any = true,
                Value::Array(a) => c.vals = a.clone(),
                other => c.vals = vec![other.clone()],
            }
            conds.push(c);
        }
        out.push(CompiledRule {
            site,
            conds,
            drop: r.drop,
            remove: r.remove.clone(),
            set: r.set.clone(),
        });
    }
    Ok(out)
}

fn field_value<'a>(m: &'a Map<String, Value>, path: &str) -> Option<&'a Value> {
    let mut cur: Option<&Value> = None;
    for (i, part) in path.split('.').enumerate() {
        if i == 0 {
            cur = m.get(part);
        } else {
            cur = match cur? {
                Value::Object(obj) => obj.get(part),
                Value::Array(arr) => part.parse::<usize>().ok().and_then(|idx| arr.get(idx)),
                _ => None,
            };
        }
        if cur.is_none() {
            return None;
        }
    }
    cur
}

fn cond_ok(v: &Value, c: &Cond) -> bool {
    if c.any {
        return non_empty(v);
    }
    if let Some(re) = &c.re {
        return match v {
            Value::String(s) => re.is_match(s),
            Value::Number(n) => re.is_match(&n.to_string()),
            Value::Bool(b) => re.is_match(if *b { "true" } else { "false" }),
            _ => false,
        };
    }
    c.vals.iter().any(|want| json_eq(v, want))
}

fn json_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => x.as_f64() == y.as_f64(),
        _ => a == b,
    }
}

fn cm_mark_positive(m: &Map<String, Value>) -> bool {
    let Some(v) = m.get("cm_mark").or_else(|| m.get("cmMark")) else {
        return false;
    };
    match v {
        Value::Number(n) => n.as_f64().map(|x| x > 0.0).unwrap_or(false),
        Value::String(s) => s.trim().parse::<f64>().map(|x| x > 0.0).unwrap_or(false),
        Value::Bool(b) => *b,
        _ => false,
    }
}

fn is_ad_card_value(s: &str) -> bool {
    let v = s.trim().to_ascii_lowercase();
    v == "ad" || v == "cm" || v.starts_with("ad_") || v.starts_with("cm_")
}

fn array_index(path: &str) -> Option<usize> {
    let open = path.rfind('[')?;
    if !path.ends_with(']') {
        return None;
    }
    path[open + 1..path.len() - 1].parse::<usize>().ok()
}

fn has_zh_ad_text(m: &Map<String, Value>) -> bool {
    const WORDS: [&str; 6] = ["广告", "推广", "赞助", "商单", "带货", "品牌合作"];
    for v in m.values() {
        if let Value::String(s) = v {
            if s.len() > 256 {
                continue;
            }
            if WORDS.iter().any(|w| s.contains(w)) {
                return true;
            }
        }
    }
    false
}

fn may_contain_ad(body: &[u8]) -> bool {
    const MARKERS: &[&str] = &[
        "\"is_ad\"",
        "\"isAd\"",
        "\"is_ad_loc\"",
        "\"isAdLoc\"",
        "\"is_advert\"",
        "\"isAdvert\"",
        "\"is_commercial\"",
        "\"isCommercial\"",
        "\"native_ad\"",
        "\"nativeAd\"",
        "\"ad_info\"",
        "\"ad_callback\"",
        "\"ad_extra\"",
        "\"ad_list\"",
        "\"adList\"",
        "\"ads\":",
        "\"adPlacements\"",
        "\"playerAds\"",
        "\"adSlot\"",
        "\"adUnit\"",
        "\"adBreak\"",
        "\"adServer\"",
        "\"advertiser\"",
        "\"is_sponsored\"",
        "\"isSponsored\"",
        "\"sponsored\"",
        "\"is_promoted\"",
        "\"isPromoted\"",
        "\"ad_type\"",
        "\"adType\"",
        "\"ad_slots\"",
        "\"commercial_info\"",
        "\"ad_id\"",
        "\"creative_id\"",
        "\"impression_id\"",
        "\"click_url\"",
        "\"clickid\"",
        "\"sponsor\"",
        // B 站首页/动态推荐流：广告卡常用 card_type=cm/ad、card_goto=cm_* 标注，
        // 这类响应没有 ad_info，若不把它们当作命中标记，整包 JSON 会提前跳过，
        // 后面的逐条判定根本不会执行。
        "\"card_type\":\"cm",
        "\"card_type\":\"ad",
        "\"cardType\":\"cm",
        "\"cardType\":\"ad",
        "\"card_goto\":\"cm",
        "\"card_goto\":\"ad",
        "\"cardGoto\":\"cm",
        "\"cardGoto\":\"ad",
        "\"cm_mark\":",
        "\"cmMark\":",
        "\"goto\":\"ad\"",
        // 通用广告键（与 `is_ad_key` 新增项保持一致）：这些字段名一出现就说明
        // 整包 JSON 里有投放数据，必须先进入逐条判定再决定删不删。
        "\"advert\"",
        "\"adverts\"",
        "\"advertisement\"",
        "\"advertisements\"",
        "\"advertising\"",
        "\"sponsors\"",
        "\"sponsored_list\"",
        "\"sponsoredList\"",
        "\"native_ads\"",
        "\"nativeAds\"",
        "\"adsList\"",
        "\"ad_source\"",
        "\"adserver\"",
    ];
    MARKERS
        .iter()
        .any(|m| body.windows(m.len()).any(|w| w == m.as_bytes()))
}

fn is_ad_key(k: &str) -> bool {
    matches!(
        k,
        "ad_info"
            | "ad_callback"
            | "ad_extra"
            | "ad_list"
            | "adList"
            | "adsList"
            | "ads"
            | "ad_slots"
            | "ad_slot"
            | "adPlacements"
            | "playerAds"
            | "sponsored_ads"
            | "commercial_info"
            // 以下为 r211b 后补的通用广告键：语义引擎原先只认 `ad_*` 前缀，
            // 大量站点用 advert/advertisement/advertising/sponsor/nativeAds 命名，
            // 结果这些广告容器从来没被删过（"语义参与太少"的字段层原因）。
            | "advert"
            | "adverts"
            | "advertisement"
            | "advertisements"
            | "advertising"
            | "sponsor"
            | "sponsors"
            | "sponsored_list"
            | "sponsoredList"
            | "native_ads"
            | "nativeAds"
    ) || (k.starts_with("ad_") && k.len() > 3)
}

fn non_empty(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::String(s) => !s.trim().is_empty(),
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().map(|x| x != 0.0).unwrap_or(true),
        Value::Object(m) => !m.is_empty(),
        Value::Array(a) => !a.is_empty(),
    }
}

fn truthy(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().map(|x| x != 0.0).unwrap_or(false),
        Value::String(s) => matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"),
        _ => false,
    }
}

fn is_ad_item(m: &Map<String, Value>) -> bool {
    if let Some(Value::String(g)) = m.get("goto") {
        if matches!(
            g.to_ascii_lowercase().as_str(),
            "ad" | "cm" | "ad_goods" | "ads" | "promotion" | "promoted"
        ) {
            return true;
        }
    }
    // B 站首页推荐流的广告卡没有 goto/ad_info，而是靠 card_type/card_goto
    // 标记（cm、cm_v2、cm_ad、cm_video 等）。只按 cm_/ad_ 前缀识别，
    // 普通视频卡的 card_type=small_cover_v2 / card_goto=av 不受影响。
    for k in ["card_type", "cardType", "card_goto", "cardGoto"] {
        if let Some(Value::String(s)) = m.get(k) {
            let v = s.trim().to_ascii_lowercase();
            if v == "ad" || v == "cm" || v.starts_with("ad_") || v.starts_with("cm_") {
                return true;
            }
        }
    }
    // 移动端 feed 用 cm_mark 非零标记商业推广，值为 0 时是普通内容。
    if let Some(v) = m.get("cm_mark").or_else(|| m.get("cmMark")) {
        if let Some(n) = v.as_f64() {
            if n > 0.0 {
                return true;
            }
        } else if let Some(s) = v.as_str() {
            if s.trim().parse::<f64>().map(|n| n > 0.0).unwrap_or(false) {
                return true;
            }
        }
    }
    for k in [
        "is_ad",
        "isAd",
        "is_ad_loc",
        "isAdLoc",
        "is_sponsored",
        "isSponsored",
        "sponsored",
        "is_promoted",
        "isPromoted",
        "isAdvert",
        "is_advert",
        "is_commercial",
        "isCommercial",
        "advertisement",
        "native_ad",
        "nativeAd",
    ] {
        if m.get(k).map(truthy).unwrap_or(false) {
            return true;
        }
    }
    // 通用投放位特征：带 ad_source / adserver 且带曝光或素材 id 的对象，
    // 基本只可能是广告条目（普通业务对象不会同时出现这几项）。
    let has_source = m.contains_key("ad_source") || m.contains_key("adserver");
    let has_delivery_id = m.contains_key("impression_id")
        || m.contains_key("impressionId")
        || m.contains_key("creative_id")
        || m.contains_key("creativeId")
        || m.contains_key("ad_slot_id");
    if has_source && has_delivery_id {
        return true;
    }
    for (k, v) in m {
        let norm: String = k
            .chars()
            .filter(|c| !matches!(c, '_' | '-' | '.' | ' '))
            .flat_map(|c| c.to_lowercase())
            .collect();
        match norm.as_str() {
            "isad" | "isadloc" | "issponsored" | "sponsored" | "ispromoted" | "isadvert"
            | "iscommercial" | "advertisement" | "nativead" => {
                if truthy(v) {
                    return true;
                }
            }
            "adslot" | "adunit" | "adbreak" | "adinfo" | "adtype" | "adserver" => {
                if non_empty(v) {
                    return true;
                }
            }
            _ => {}
        }
    }
    for k in ["ad_type", "adType", "creative_type"] {
        if m.get(k).map(non_empty).unwrap_or(false) {
            return true;
        }
    }
    for k in ["ad_info", "ad_callback", "ad_extra", "commercial_info"] {
        if m.get(k).map(non_empty).unwrap_or(false) {
            return true;
        }
    }
    false
}
