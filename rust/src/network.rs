//! 第一引擎：ABP / uBO / AdGuard 网络规则解析与 URL 匹配。
//!
//! 设计目标与 Go 版 `internal/rules` 对齐：
//! - 域名表 + 结构化规则 + 通用规则 token 反向索引；
//! - `||域名^`、路径子串、`*` 通配、`/regex/`、`@@` 例外、`$important`；
//! - `$third-party`、`$domain=`、`$denyallow`、资源类型、方法等修饰符；
//! - 不改变原规则文本，快照/订阅导入可直接复用同一份 rules.d。

use crate::hls::HlsRule;
use serde::Serialize;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::hash::{Hash, Hasher};
use std::ops::{Deref, DerefMut};
use std::sync::{Arc, Mutex, RwLock};

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use ahash::{AHashMap as HashMap, AHashSet as HashSet};
use aho_corasick::AhoCorasick;
use regex::{Regex, RegexBuilder};
use url::Url;

/// `$app=<包名>` 处置开关。false（默认）忽略作用域按全局生效；true 整条丢弃。
/// 与 Go 端 `rules.SetAppScopeDrop` 一一对应，由宿主按 uci 配置调用一次。
static APP_SCOPE_DROP: AtomicBool = AtomicBool::new(false);

pub fn set_app_scope_drop(v: bool) {
    APP_SCOPE_DROP.store(v, Ordering::Relaxed);
}

pub fn app_scope_drop_enabled() -> bool {
    APP_SCOPE_DROP.load(Ordering::Relaxed)
}

const MAX_COMPILED_REGEX: usize = 4096;
const MATCH_BUCKETS: usize = 24;
static REGEX_COMPILED: AtomicUsize = AtomicUsize::new(0);

pub fn regex_compiled() -> usize {
    REGEX_COMPILED.load(Ordering::Relaxed)
}

pub fn reset_regex_compiled() {
    REGEX_COMPILED.store(0, Ordering::Relaxed);
}

pub const TYPE_DOCUMENT: u16 = 1 << 0;
pub const TYPE_SUBDOCUMENT: u16 = 1 << 1;
pub const TYPE_SCRIPT: u16 = 1 << 2;
pub const TYPE_STYLESHEET: u16 = 1 << 3;
pub const TYPE_IMAGE: u16 = 1 << 4;
pub const TYPE_FONT: u16 = 1 << 5;
pub const TYPE_MEDIA: u16 = 1 << 6;
pub const TYPE_OBJECT: u16 = 1 << 7;
pub const TYPE_XHR: u16 = 1 << 8;
pub const TYPE_PING: u16 = 1 << 9;
pub const TYPE_WEBSOCKET: u16 = 1 << 10;
pub const TYPE_OTHER: u16 = 1 << 11;
pub const TYPE_ALL: u16 = TYPE_DOCUMENT
    | TYPE_SUBDOCUMENT
    | TYPE_SCRIPT
    | TYPE_STYLESHEET
    | TYPE_IMAGE
    | TYPE_FONT
    | TYPE_MEDIA
    | TYPE_OBJECT
    | TYPE_XHR
    | TYPE_PING
    | TYPE_WEBSOCKET
    | TYPE_OTHER;

fn type_name(name: &str) -> Option<u16> {
    Some(match name {
        "document" | "doc" | "popup" => TYPE_DOCUMENT,
        "subdocument" | "frame" | "amp-ad" | "amp-embed" => TYPE_SUBDOCUMENT,
        "script" => TYPE_SCRIPT,
        "stylesheet" | "css" => TYPE_STYLESHEET,
        "image" | "img" => TYPE_IMAGE,
        "font" => TYPE_FONT,
        "media" => TYPE_MEDIA,
        "object" | "object-subrequest" => TYPE_OBJECT,
        "xmlhttprequest" | "xhr" => TYPE_XHR,
        "ping" => TYPE_PING,
        "websocket" => TYPE_WEBSOCKET,
        "other" | "webrtc" => TYPE_OTHER,
        _ => return None,
    })
}

/// 按 Sec-Fetch-Dest 映射成资源类型；空值表示“未知，不做类型过滤”。
pub fn dest_mask(dest: &str) -> u16 {
    match dest.trim().to_ascii_lowercase().as_str() {
        "document" => TYPE_DOCUMENT,
        "iframe" | "frame" => TYPE_SUBDOCUMENT,
        "script" => TYPE_SCRIPT,
        "style" => TYPE_STYLESHEET,
        "image" => TYPE_IMAGE,
        "font" => TYPE_FONT,
        "video" | "audio" => TYPE_MEDIA,
        "empty" => TYPE_XHR,
        "" => 0,
        _ => TYPE_OTHER,
    }
}

#[derive(Debug, Clone)]
pub struct Replace {
    pub src: String,
    pub repl: String,
    pub re: Regex,
}

/// 延迟编译的正则：解析 20 万条规则时不做 5000 次 `Regex::new`，
/// 只有候选规则真正进入匹配时才编译。未命中的规则永远不付编译成本。
#[derive(Debug)]
pub struct LazyRegex {
    pattern: String,
    re: std::sync::OnceLock<Option<Regex>>,
}

impl LazyRegex {
    fn new(pattern: String) -> Self {
        Self {
            pattern,
            re: std::sync::OnceLock::new(),
        }
    }
    fn ensure_compiled(&self) -> bool {
        self.re
            .get_or_init(|| {
                if REGEX_COMPILED.load(Ordering::Relaxed) >= MAX_COMPILED_REGEX {
                    return None;
                }
                let built = RegexBuilder::new(&self.pattern)
                    .size_limit(2 * 1024 * 1024)
                    .dfa_size_limit(1024 * 1024)
                    .build()
                    .ok();
                if built.is_some() {
                    REGEX_COMPILED.fetch_add(1, Ordering::Relaxed);
                }
                built
            })
            .is_some()
    }
    fn is_match(&self, s: &str) -> bool {
        if !self.ensure_compiled() {
            return false;
        }
        self.re
            .get()
            .and_then(|r| r.as_ref())
            .map(|r| r.is_match(s))
            .unwrap_or(false)
    }
}

#[derive(Debug, Clone)]
pub struct CompactList<T>(Option<Box<Vec<T>>>);

impl<T> Default for CompactList<T> {
    fn default() -> Self {
        Self(None)
    }
}

impl<T> CompactList<T> {
    pub const fn new() -> Self {
        Self(None)
    }

    pub fn push(&mut self, value: T) {
        self.0
            .get_or_insert_with(|| Box::new(Vec::new()))
            .push(value);
    }

    pub fn as_slice(&self) -> &[T] {
        match &self.0 {
            Some(v) => v.as_slice(),
            None => &[],
        }
    }

    pub fn as_vec(&self) -> Option<&Vec<T>> {
        self.0.as_deref()
    }

    pub fn into_vec(self) -> Vec<T> {
        match self.0 {
            Some(v) => *v,
            None => Vec::new(),
        }
    }
}

impl<T> Deref for CompactList<T> {
    type Target = [T];
    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl<T> DerefMut for CompactList<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.0
            .get_or_insert_with(|| Box::new(Vec::new()))
            .as_mut_slice()
    }
}

impl<'a, T> IntoIterator for &'a CompactList<T> {
    type Item = &'a T;
    type IntoIter = std::slice::Iter<'a, T>;
    fn into_iter(self) -> Self::IntoIter {
        self.as_slice().iter()
    }
}

impl<T> Extend<T> for CompactList<T> {
    fn extend<I: IntoIterator<Item = T>>(&mut self, iter: I) {
        for item in iter {
            self.push(item);
        }
    }
}

impl<T: PartialEq> PartialEq<Vec<T>> for CompactList<T> {
    fn eq(&self, other: &Vec<T>) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl<T: Serialize> Serialize for CompactList<T> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(self.len()))?;
        for item in self.iter() {
            seq.serialize_element(item)?;
        }
        seq.end()
    }
}

impl<T> From<Vec<T>> for CompactList<T> {
    fn from(value: Vec<T>) -> Self {
        if value.is_empty() {
            Self(None)
        } else {
            Self(Some(Box::new(value)))
        }
    }
}

#[derive(Debug, Clone)]
pub struct Rule {
    pub index: usize,
    pub src: String,
    // 纯修饰符规则当前不解析，但保留占位以维持后续规则的索引稳定。
    pub disabled: bool,
    pub exception: bool,
    pub important: bool,
    pub match_case: bool,
    pub third_party: i8,
    pub type_mask: u16,
    pub type_neg: u16,
    pub methods: CompactList<String>,
    pub methods_neg: CompactList<String>,
    pub domains_pos: CompactList<String>,
    pub domains_neg: CompactList<String>,
    pub domains_regex: CompactList<String>,
    pub domains_regex_neg: CompactList<String>,
    pub host: Option<Arc<str>>,
    pub path_sub: String,
    pub sub: String,
    pub glob: Option<Arc<str>>,
    pub glob_path: bool,
    pub end_anchor: bool,
    pub wild: Option<std::sync::Arc<LazyRegex>>,
    pub wild_all: bool,
    pub replace: Option<Replace>,
    pub redirect: String,
    pub remove_params: CompactList<String>,
    pub remove_cookies: CompactList<String>,
    pub remove_headers: CompactList<String>,
    pub csp: String,
    pub permissions: String,
    pub url_transform: Option<Replace>,
    pub inline_script: bool,
    pub inline_font: bool,
    pub to_pos: CompactList<String>,
    pub to_neg: CompactList<String>,
    pub strip_set_cookie: bool,
    pub set_cookie_names: CompactList<String>,
    pub json_prune: CompactList<String>,
    pub webrtc: bool,
    /// `$sni`：握手前精确 host 阻断标记（对齐 Go）。带 `$sni` 的纯 host 锚点
    /// 规则不进域名表，而是保留为网络规则，供 TLS ClientHello 阶段 SNI 阻断。
    pub sni: bool,
    pub denyallow: CompactList<String>,
    pub hls: CompactList<HlsRule>,
}

impl Rule {
    fn is_modifier(&self) -> bool {
        self.replace.is_some()
            || self.url_transform.is_some()
            || !self.redirect.is_empty()
            || !self.remove_params.is_empty()
            || !self.remove_cookies.is_empty()
            || !self.remove_headers.is_empty()
            || !self.csp.is_empty()
            || !self.permissions.is_empty()
            || self.inline_script
            || self.inline_font
            || self.strip_set_cookie
            || self.webrtc
            || !self.json_prune.is_empty()
            || !self.hls.is_empty()
    }

    fn type_ok(&self, mask: u16) -> bool {
        if mask == 0 {
            return true;
        }
        if self.type_neg & mask != 0 {
            return false;
        }
        if self.type_mask == 0 {
            return true;
        }
        self.type_mask & mask != 0
    }

    fn method_ok(&self, method_upper: &str) -> bool {
        if method_upper.is_empty() || (self.methods.is_empty() && self.methods_neg.is_empty()) {
            return true;
        }
        if self
            .methods_neg
            .iter()
            .any(|x| x.eq_ignore_ascii_case(method_upper))
        {
            return false;
        }
        if self.methods.is_empty() {
            return true;
        }
        self.methods
            .iter()
            .any(|x| x.eq_ignore_ascii_case(method_upper))
    }
}

#[derive(Debug, Clone, Default)]
pub struct MatchResult {
    pub block: bool,
    pub rule: String,
    pub exception: bool,
    pub cached: bool,
    pub redirect: String,
    pub replace: Option<Replace>,
    pub remove_params: Vec<String>,
    pub remove_cookies: Vec<String>,
    pub remove_headers: Vec<String>,
    pub csp: String,
    pub permissions: String,
    pub url_transform: Option<Replace>,
    pub inline_script: bool,
    pub inline_font: bool,
    pub strip_set_cookie: bool,
    pub set_cookie_names: Vec<String>,
    pub json_prune: Vec<String>,
    pub webrtc: bool,
    pub hls: Vec<HlsRule>,
}

#[derive(Debug)]
struct UrlInfo {
    host: String,
    // CNAME 链别名（已小写、去尾点）。主域名干净但 CNAME 指向广告域时靠它命中。
    aliases: Vec<String>,
    path: String,
    path_low: String,
    full: String,
    low: String,
    host_reg: String,
}

impl UrlInfo {
    fn new(host: &str, raw: &str) -> Self {
        Self::new_aliases(host, raw, &[])
    }

    fn new_aliases(host: &str, raw: &str, aliases: &[String]) -> Self {
        let mut info = Self {
            host: host.trim_end_matches('.').to_ascii_lowercase(),
            aliases: aliases
                .iter()
                .map(|a| a.trim_end_matches('.').to_ascii_lowercase())
                .filter(|a| !a.is_empty() && a != &host.trim_end_matches('.').to_ascii_lowercase())
                .collect(),
            path: String::new(),
            path_low: String::new(),
            full: raw.to_string(),
            low: raw.to_ascii_lowercase(),
            host_reg: String::new(),
        };
        if let Ok(u) = Url::parse(raw) {
            if let Some(h) = u.host_str() {
                info.host = h.trim_end_matches('.').to_ascii_lowercase();
            }
            let mut p = u.path().to_string();
            if let Some(q) = u.query() {
                p.push('?');
                p.push_str(q);
            }
            info.path = p;
            info.path_low = info.path.to_ascii_lowercase();
        }
        info.host_reg = registrable(&info.host);
        info
    }
}

fn page_host(referer: &str) -> String {
    if referer.is_empty() {
        return String::new();
    }
    let raw = if referer.contains("://") {
        referer.to_string()
    } else {
        format!("http://{referer}")
    };
    Url::parse(&raw)
        .ok()
        .and_then(|u| {
            u.host_str()
                .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
        })
        .unwrap_or_default()
}

fn second_level(domain: &str) -> bool {
    matches!(
        domain,
        "com.cn"
            | "net.cn"
            | "org.cn"
            | "gov.cn"
            | "edu.cn"
            | "co.uk"
            | "org.uk"
            | "com.au"
            | "co.jp"
            | "com.hk"
            | "com.tw"
            | "com.sg"
            | "co.kr"
    )
}

pub fn registrable(host: &str) -> String {
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() <= 2 {
        return host.to_string();
    }
    let last2 = labels[labels.len() - 2..].join(".");
    if second_level(&last2) && labels.len() >= 3 {
        return labels[labels.len() - 3..].join(".");
    }
    last2
}

fn host_any_hit(host: &str, aliases: &[String], domain: &str) -> bool {
    suffix_hit(host, domain) || aliases.iter().any(|a| suffix_hit(a, domain))
}

pub fn suffix_hit(host: &str, domain: &str) -> bool {
    if domain.contains('*') {
        // AdGuard 的 domain= 支持 `*.foo.com` / `ads*.foo.com` 这类通配。
        // 保持域名后缀语义：host 的每一级后缀都尝试整串 glob 匹配。
        return host_suffixes(host).any(|suf| glob_match(domain, suf, true, true));
    }
    if host.len() < domain.len() {
        return false;
    }
    let start = host.len() - domain.len();
    if !host.is_char_boundary(start) {
        return false;
    }
    if &host[start..] != domain {
        return false;
    }
    start == 0 || host.as_bytes()[start - 1] == b'.'
}

/// 从完整 host 到各级后缀的零分配迭代：`a.b.c`、`b.c`、`c`。
pub fn host_suffixes(host: &str) -> impl Iterator<Item = &str> {
    std::iter::once(host).chain(host.match_indices('.').map(move |(i, _)| &host[i + 1..]))
}

pub fn is_domain(d: &str) -> bool {
    if d.len() > 253 || !d.contains('.') {
        return false;
    }
    d.bytes().all(|b| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-' || b == b'*'
    })
}

/// 把正则里「非量词的字面量 `{`」转义成 `\{`。Rust regex crate 对 `{` 后跟
/// 非数字会直接报错，而 Go RE2 把这种 `{` 当字面量；订阅里存在
/// `$replace=/locker:{\s+timer:.../`、`/return function(){...}/` 这类写法，
/// 不转义会让 Rust 把这些规则整条丢弃（与 Go 计数不一致）。只转义字面量，
/// `{2}`/`{2,5}`/`{2,}` 这类合法量词保持原样。
fn escape_regex_literal_brace(pat: &str) -> String {
    let bytes = pat.as_bytes();
    let mut out = String::with_capacity(pat.len());
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if c == b'\\' && i + 1 < bytes.len() {
            out.push('\\');
            out.push(bytes[i + 1] as char);
            i += 2;
            continue;
        }
        if c == b'{' {
            let mut j = i + 1;
            let mut quant = false;
            if j < bytes.len() && bytes[j].is_ascii_digit() {
                while j < bytes.len() && bytes[j].is_ascii_digit() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'}' {
                    quant = true;
                } else if j < bytes.len() && bytes[j] == b',' {
                    j += 1;
                    while j < bytes.len() && bytes[j].is_ascii_digit() {
                        j += 1;
                    }
                    if j < bytes.len() && bytes[j] == b'}' {
                        quant = true;
                    }
                }
            }
            if quant {
                out.push('{');
            } else {
                out.push('\\');
                out.push('{');
            }
            i += 1;
            continue;
        }
        out.push(c as char);
        i += 1;
    }
    out
}

/// 解析 `$replace=/re/str/`；失败返回 None。
fn parse_replace(val: &str) -> Option<Replace> {
    let v = val.trim();
    if v.len() < 3 || !v.starts_with('/') {
        return None;
    }
    let bytes = v.as_bytes();
    let mut pat = String::new();
    let mut i = 1;
    while i < bytes.len() {
        let c = bytes[i];
        if c == b'\\' && i + 1 < bytes.len() {
            pat.push(c as char);
            i += 1;
            pat.push(bytes[i] as char);
        } else if c == b'/' {
            i += 1;
            break;
        } else {
            pat.push(c as char);
        }
        i += 1;
    }
    let mut rep = String::new();
    while i < bytes.len() {
        let c = bytes[i];
        if c == b'\\' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'/' {
                rep.push('/');
                i += 1;
            } else {
                rep.push(c as char);
                i += 1;
                rep.push(bytes[i] as char);
            }
        } else if c == b'/' {
            break;
        } else {
            rep.push(c as char);
        }
        i += 1;
    }
    if pat.is_empty() {
        return None;
    }
    // 对齐 Go RE2：字面量 `{` 转义后再编译，避免 Rust regex 把规则整条丢弃。
    let re = Regex::new(&format!("(?i){}", escape_regex_literal_brace(&pat))).ok()?;
    // AdGuard 用 \1，Rust regex 用 $1
    let repl = Regex::new(r"\\([0-9])")
        .ok()?
        .replace_all(&rep, "$${$1}")
        .to_string();
    Some(Replace { src: pat, repl, re })
}

fn split_pipe_list(v: &str) -> Vec<String> {
    // 正则里的 | 不是分隔符，必须像 $domain= 一样跳过 /.../ 内部。
    let mut out = Vec::new();
    let mut buf = String::new();
    let mut in_re = false;
    let mut esc = false;
    for c in v.chars() {
        if esc {
            buf.push(c);
            esc = false;
            continue;
        }
        match c {
            '\\' => {
                buf.push(c);
                esc = true;
            }
            '/' => {
                in_re = !in_re;
                buf.push(c);
            }
            '|' if !in_re => {
                let t = buf.trim();
                if !t.is_empty() {
                    out.push(t.to_string());
                }
                buf.clear();
            }
            _ => buf.push(c),
        }
    }
    let t = buf.trim();
    if !t.is_empty() {
        out.push(t.to_string());
    }
    out
}

fn split_domain_value(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut buf = String::new();
    let mut in_re = false;
    let mut esc = false;
    for c in s.chars() {
        if esc {
            buf.push(c);
            esc = false;
            continue;
        }
        match c {
            '\\' => {
                buf.push(c);
                esc = true;
            }
            '/' => {
                in_re = !in_re;
                buf.push(c);
            }
            '|' if !in_re => {
                let t = buf.trim();
                if !t.is_empty() {
                    out.push(t.to_string());
                }
                buf.clear();
            }
            _ => buf.push(c),
        }
    }
    let t = buf.trim();
    if !t.is_empty() {
        out.push(t.to_string());
    }
    out
}

fn looks_like_net_option(rest: &str) -> bool {
    let t = rest.trim_start();
    let tok: String = t
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    if tok.is_empty() {
        return false;
    }
    let after = t[tok.len()..].trim_start();
    if after.starts_with('=') {
        return true;
    }
    matches!(
        tok.to_ascii_lowercase().as_str(),
        "third-party"
            | "3p"
            | "first-party"
            | "1p"
            | "important"
            | "match-case"
            | "badfilter"
            | "empty"
            | "mp4"
            | "sni"
    )
}

fn looks_like_option_list(s: &str) -> bool {
    let t = s.trim_start();
    if t.is_empty() {
        return false;
    }
    let first = t.split(',').next().unwrap_or("");
    let name = first.split('=').next().unwrap_or("").trim();
    let name = name.trim_start_matches('~').trim();
    if name.len() < 2 {
        return false;
    }
    let ok_first = name
        .as_bytes()
        .first()
        .map(|b| b.is_ascii_alphabetic())
        .unwrap_or(false)
        || name == "3p"
        || name == "1p";
    if !ok_first {
        return false;
    }
    name.chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// 找到真正的修饰符起点。正则里的 `$` 是锚点，只有 `$` 后面确实跟着
/// 一条修饰符列表时才切分；`$replace=/a$/b/` 的第一个 `$replace` 已命中。
fn find_option_start(s: &str) -> Option<usize> {
    for (i, c) in s.char_indices() {
        if c == '$' && looks_like_option_list(&s[i + 1..]) {
            return Some(i);
        }
    }
    None
}

fn split_opts(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut buf = String::new();
    let mut re_slashes = 0u8;
    let mut depth = 0i32;
    let mut prev = '\0';
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            buf.push(c);
            if let Some(n) = chars.next() {
                buf.push(n);
                prev = n;
            }
            continue;
        }
        if c == '/' {
            if prev == '=' {
                re_slashes = 1;
            } else if re_slashes == 1 {
                re_slashes = 2;
            } else if re_slashes == 2 {
                re_slashes = 0;
            }
        }
        if c == '{' {
            depth += 1;
        } else if c == '}' && depth > 0 {
            depth -= 1;
        }
        if c == ',' && re_slashes == 0 && depth == 0 {
            let t = buf.trim();
            // `$csp=script-src 'self' 'unsafe-inline',domain=...` 的逗号属于
            // CSP 值本身，不是修饰符分隔符。只有后面确实跟着修饰符名时才切。
            if !(t.starts_with("csp=") || t.starts_with("permissions="))
                || looks_like_net_option(&chars.clone().collect::<String>())
            {
                if !t.is_empty() {
                    out.push(t.to_string());
                }
                buf.clear();
                prev = '\0';
                continue;
            }
        }
        buf.push(c);
        prev = c;
    }
    let t = buf.trim();
    if !t.is_empty() {
        out.push(t.to_string());
    }
    out
}

fn normalize_resource(v: &str) -> String {
    let mut v = v.trim().to_ascii_lowercase();
    if let Some(rest) = v.strip_prefix("abp-resource:") {
        v = rest.to_string();
    }
    match v.as_str() {
        "noop-js" | "noop.js" => "blank-js".into(),
        "noop-css" | "noop.css" => "blank-css".into(),
        "noop-html" | "noop.html" => "blank-html".into(),
        "noop.txt" | "noop.text" => "blank-txt".into(),
        "noop.gif" | "1x1.gif" | "1x1-transparent.gif" => "1x1.gif".into(),
        _ => v,
    }
}

/// 解析一条网络规则；不支持的写法返回 None。
fn parse_net_rule(line: &str, index: usize) -> Option<Rule> {
    let mut exception = false;
    let mut body = line.trim().to_string();
    if let Some(rest) = body.strip_prefix("@@") {
        exception = true;
        body = rest.to_string();
    }

    let mut opts = String::new();
    if let Some(i) = find_option_start(&body) {
        opts = body[i + 1..].to_string();
        body.truncate(i);
    }
    // ABP/AdGuard 的末尾 `|` 是 URL 结束锚点，不属于路径内容。
    // 之前把 `|` 当普通字符，导致 `@@|http://.../page|$document`
    // 这类精确例外在真实 URL 上永不命中。但该锚点只对 host 锚定规则
    // （`||host/path|` 或 `|http://.../page|`）成立；裸 path 规则
    // （`728x90.jpg|`、`.gif|$domain=...`）的末尾 `|` 若也剥离，会把
    // `728x90.jpg` 误判成域名进 block 表，Go 因保留 `|` 使 isDomain 失败
    // 走 Sub 分支计入 net。这里只对 host 锚定规则剥离，裸 path 保留对齐 Go。
    let mut end_anchor = false;
    let host_anchored = body.starts_with("||") || body.starts_with('|');
    if host_anchored && body.ends_with('|') {
        body.pop();
        end_anchor = true;
    }

    let mut r = Rule {
        index,
        src: line.to_string(),
        disabled: false,
        exception,
        important: false,
        match_case: false,
        third_party: 0,
        type_mask: 0,
        type_neg: 0,
        methods: CompactList::new(),
        methods_neg: CompactList::new(),
        domains_pos: CompactList::new(),
        domains_neg: CompactList::new(),
        domains_regex: CompactList::new(),
        domains_regex_neg: CompactList::new(),
        host: None,
        path_sub: String::new(),
        sub: String::new(),
        glob: None,
        glob_path: false,
        end_anchor: false,
        wild: None,
        wild_all: false,
        replace: None,
        redirect: String::new(),
        remove_params: CompactList::new(),
        remove_cookies: CompactList::new(),
        remove_headers: CompactList::new(),
        csp: String::new(),
        permissions: String::new(),
        url_transform: None,
        inline_script: false,
        inline_font: false,
        to_pos: CompactList::new(),
        to_neg: CompactList::new(),
        strip_set_cookie: false,
        set_cookie_names: CompactList::new(),
        json_prune: CompactList::new(),
        webrtc: false,
        sni: false,
        denyallow: CompactList::new(),
        hls: CompactList::new(),
    };
    r.end_anchor = end_anchor;

    let mut supported = 0usize;
    let mut unsupported = 0usize;

    if !opts.is_empty() {
        for raw in split_opts(&opts) {
            let mut raw = raw.trim().to_string();
            if raw.is_empty() {
                continue;
            }
            let mut neg = false;
            if let Some(rest) = raw.strip_prefix('~') {
                neg = true;
                raw = rest.to_string();
            }
            let (key, val) = match raw.find('=') {
                Some(i) => (raw[..i].to_ascii_lowercase(), raw[i + 1..].to_string()),
                None => (raw.to_ascii_lowercase(), String::new()),
            };
            match key.trim() {
                "third-party" | "3p" => {
                    r.third_party = if neg { 2 } else { 1 };
                    supported += 1;
                }
                "first-party" | "1p" => {
                    r.third_party = if neg { 1 } else { 2 };
                    supported += 1;
                }
                "important" => {
                    r.important = !neg;
                    supported += 1;
                }
                "match-case" => {
                    r.match_case = !neg;
                    supported += 1;
                }
                "domain" | "from" => {
                    for d in split_domain_value(&val) {
                        let mut d = d.trim().to_string();
                        let dneg = d.starts_with('~');
                        if dneg {
                            d = d[1..].trim().to_string();
                        }
                        if d.starts_with('/') && d.ends_with('/') && d.len() > 2 {
                            let expr = d[1..d.len() - 1].to_string();
                            if Regex::new(&format!("(?i){expr}")).is_err() {
                                return None;
                            }
                            if dneg {
                                r.domains_regex_neg.push(expr);
                            } else {
                                r.domains_regex.push(expr);
                            }
                            continue;
                        }
                        let d = d.trim_matches('.').to_ascii_lowercase();
                        if d.is_empty() {
                            continue;
                        }
                        if dneg {
                            if is_domain(&d) {
                                r.domains_neg.push(d);
                            }
                        } else if is_domain(&d) {
                            r.domains_pos.push(d);
                        }
                    }
                    supported += 1;
                }
                "denyallow" => {
                    for d in val.split('|') {
                        let dd = d.trim().trim_matches('.').to_ascii_lowercase();
                        if is_domain(&dd) {
                            r.denyallow.push(dd);
                        }
                    }
                    supported += 1;
                }
                "badfilter" => return None,
                "method" => {
                    for m in val.split('|') {
                        let m = m.trim().to_ascii_uppercase();
                        if m.is_empty() {
                            continue;
                        }
                        if neg {
                            r.methods_neg.push(m);
                        } else {
                            r.methods.push(m);
                        }
                    }
                    supported += 1;
                }
                "replace" => {
                    if let Some(rp) = parse_replace(&val) {
                        r.replace = Some(rp);
                        supported += 1;
                    } else {
                        unsupported += 1;
                    }
                }
                "redirect" | "redirect-rule" | "rewrite" => {
                    r.redirect = normalize_resource(&val);
                    if r.redirect.is_empty() {
                        r.redirect = "blank-js".into();
                    }
                    supported += 1;
                }
                "empty" => {
                    r.redirect = "empty".into();
                    supported += 1;
                }
                "removeparam" => {
                    // 无值表示删除全部查询参数；Go 端识别 "*"。
                    let list = if val.is_empty() {
                        vec!["*".to_string()]
                    } else {
                        split_pipe_list(&val)
                    };
                    if list.is_empty() {
                        unsupported += 1;
                    } else {
                        r.remove_params = list.into();
                        supported += 1;
                    }
                }
                "cookie" => {
                    let list = if val.is_empty() {
                        vec!["*".to_string()]
                    } else {
                        split_pipe_list(&val)
                    };
                    if list.is_empty() {
                        unsupported += 1;
                    } else {
                        r.remove_cookies = list.into();
                        supported += 1;
                    }
                }
                "header" | "removeheader" => {
                    if val.is_empty() {
                        unsupported += 1;
                    } else {
                        r.remove_headers = split_pipe_list(&val).into();
                        supported += 1;
                    }
                }
                "csp" => {
                    if val.is_empty() {
                        unsupported += 1;
                    } else {
                        r.csp = val;
                        supported += 1;
                    }
                }
                // $jsonprune=\$.ads[*]：按 JSONPath 从响应体里删字段（与 Go 同口径）。
                // 多个 $jsonprune 修饰符按顺序追加，逐个路径剪枝。
                "jsonprune" | "json-prune" => {
                    if val.is_empty() {
                        unsupported += 1;
                    } else {
                        r.json_prune.push(val);
                        supported += 1;
                    }
                }
                "permissions" => {
                    if val.is_empty() {
                        unsupported += 1;
                    } else {
                        r.permissions = val;
                        supported += 1;
                    }
                }
                "urltransform" => {
                    if let Some(rp) = parse_replace(&val) {
                        r.url_transform = Some(rp);
                        supported += 1;
                    } else {
                        unsupported += 1;
                    }
                }
                "mp4" => {
                    r.redirect = "blank-mp4".into();
                    supported += 1;
                }
                // $sni 是握手前精确 host 阻断标记（对齐 Go）：带 $sni 的纯
                // host 锚点不能进域名表，否则 SNI 阶段拿不到、也不计入 netCount。
                "sni" => {
                    r.sni = true;
                    supported += 1;
                }
                "hls" => {
                    if let Some(h) = HlsRule::parse(&val) {
                        r.hls.push(h);
                        supported += 1;
                    } else {
                        unsupported += 1;
                    }
                }
                "inline-script" => {
                    r.inline_script = true;
                    supported += 1;
                }
                "inline-font" => {
                    r.inline_font = true;
                    supported += 1;
                }
                "to" => {
                    for d in val.split('|') {
                        let d = d.trim().trim_matches('.').to_ascii_lowercase();
                        if d.is_empty() {
                            continue;
                        }
                        let tneg = d.starts_with('~');
                        let d = d.trim_start_matches('~');
                        if !is_domain(d) {
                            continue;
                        }
                        if tneg {
                            r.to_neg.push(d.to_string());
                        } else {
                            r.to_pos.push(d.to_string());
                        }
                    }
                    if r.to_pos.is_empty() && r.to_neg.is_empty() {
                        unsupported += 1;
                    } else {
                        supported += 1;
                    }
                }
                "stealth" | "jsinject" => {
                    // These are content/stealth switches rather than URL-type
                    // modifiers. Keep the rule alive so the network part still
                    // applies instead of dropping the whole filter line.
                    // 例外规则里的 $stealth/$jsinject 只关闭对应页面功能，
                    // 不是网络放行；当成 exception 会把整个域名放行。
                    if r.exception {
                        return None;
                    }
                    supported += 1;
                }
                "app" => {
                    // AdGuard 的 `$app=<包名>` 依赖客户端包名，路由器侧无法判定。
                    // 必须整条丢弃（与 Go 同口径）：`|http$app=com.rock.gota` 若按
                    // "忽略作用域"收下，会退化成纯 `|http` 前缀把全部 http/https
                    // 请求拦死（实测 DNS 220/220 NXDOMAIN、web 全断）。
                    let _ = APP_SCOPE_DROP.load(Ordering::Relaxed);
                    return None;
                }
                "all" => {
                    r.type_mask |= TYPE_ALL;
                    supported += 1;
                }
                "set-cookie" => {
                    r.strip_set_cookie = true;
                    if !val.is_empty() {
                        r.set_cookie_names = split_pipe_list(&val).into();
                    }
                    supported += 1;
                }
                "webrtc" => {
                    r.webrtc = true;
                    supported += 1;
                }
                other => {
                    if let Some(mask) = type_name(other) {
                        if neg {
                            r.type_neg |= mask;
                        } else {
                            r.type_mask |= mask;
                        }
                        supported += 1;
                    } else {
                        unsupported += 1;
                    }
                }
            }
        }
    }
    if unsupported > 0 {
        // 与 Go 端一致：只要含未知/未实现修饰符就整条丢弃，避免"部分修饰符被
        // 忽略后规则退化成纯 host 拦截"的过度拦截。
        return None;
    }

    body = body.trim().to_string();
    if body.is_empty() {
        // 与 Go 端同口径：允许"无 pattern、全靠 $domain= 定作用域"的动作类规则，
        // 例如 `$csp=…,domain=kinox.to`、`$cookie=__adblocker,domain=slate.com`。
        // 例外规则、带资源类型掩码的规则（`$image,script,…,domain=x`）继续丢弃。
        if r.exception || r.type_mask != 0 || r.type_neg != 0 {
            return None;
        }
        if r.domains_pos.is_empty() && r.domains_neg.is_empty() && r.domains_regex.is_empty() {
            return None;
        }
        let has_action = !r.csp.is_empty()
            || !r.permissions.is_empty()
            || r.replace.is_some()
            || r.url_transform.is_some()
            || !r.remove_cookies.is_empty()
            || !r.remove_params.is_empty()
            || !r.remove_headers.is_empty()
            || !r.json_prune.is_empty()
            || r.strip_set_cookie
            // $webrtc 本身就是"页面级动作"，$webrtc,domain=x 这类无 pattern 规则
            // 必须收下，否则 Rust 侧 webrtc_for() 永远是空集（之前就是这样漏的）。
            || r.webrtc;
        if !has_action {
            return None;
        }
        return Some(r);
    }

    // ||example.com^ / ||example.com/path / ||example.com^*ad.js
    if let Some(rest) = body.strip_prefix("||") {
        let search_from = if rest.starts_with("*.") { 2 } else { 0 };
        // host 截断只认 `^` 和 `/`，与 Go 端同口径。`*` 必须保留在 host 里
        // 作为标签内通配（如 `||p*-ad-sign.com^`），由 suffix_hit 的 glob 分支
        // 匹配；若把 `*` 也当截断符，host 会被切成 `p` 后因无点被丢弃，
        // 这类 host 通配规则整批漏掉（Go/audit 口径下约 700 条）。
        let cut = rest[search_from..]
            .char_indices()
            .find(|(_, c)| *c == '^' || *c == '/')
            .map(|(i, _)| search_from + i)
            .unwrap_or(rest.len());
        let host = rest[..cut].to_ascii_lowercase();
        let mut tail = rest[cut..].to_string();
        if let Some(t) = tail.strip_prefix('^') {
            tail = t.to_string();
        }
        // 保留开头的 '/'：`||host/ad/` 必须按路径前缀匹配。以前把 '/' 剥掉后
        // path_sub 退化成子串 "ad/"，会命中 URL 里哈希尾部恰好出现的 "...522ad/..."，
        // 把红果正片（tos-cn-v-6fcc8e 桶）一起误杀。

        if host.is_empty() {
            return None;
        }
        let host = host.trim_matches('.').to_string();
        let host = host.strip_prefix("*.").unwrap_or(&host).to_string();
        if !is_domain(&host) {
            return None;
        }
        r.host = Some(Arc::from(host.as_str()));
        if tail.contains('*') {
            // 12k+ 条规则都含 `*`。全部编译成正则会在 4096 个后静默停止，
            // 后面的通配规则永远不命中；这里改用线性 glob，内存恒定。
            let lowered = tail.to_ascii_lowercase();
            let pat = if lowered.starts_with('/') {
                lowered
            } else {
                format!("/{lowered}")
            };
            r.glob = Some(Arc::from(pat.as_str()));
            r.glob_path = true;
        } else if !tail.is_empty() {
            r.path_sub = if r.match_case {
                tail
            } else {
                tail.to_ascii_lowercase()
            };
        }
        return Some(r);
    }

    // /regex/
    if body.starts_with('/') && body.ends_with('/') && body.len() > 2 {
        let expr = &body[1..body.len() - 1];
        let pat = if r.match_case {
            expr.to_string()
        } else {
            format!("(?i){expr}")
        };
        // 对齐 Go RE2：加载时立即校验正则，编译失败（如 \1 反向引用、
        // (?!...) 负向前瞻——Rust regex 与 RE2 都不支持）整条丢弃，避免
        // 计入 netCount 却因延迟编译永不命中（假规则）。
        if Regex::new(&pat).is_err() {
            return None;
        }
        // 再对齐 RE2 的重复次数上限：`{m,n}` 上限超过 1000 时 RE2 拒绝，
        // Rust regex 默认接受，需显式校验避免双架构漂移。
        if !regex_repeat_ok(expr, 1000) {
            return None;
        }
        r.wild = Some(std::sync::Arc::new(LazyRegex::new(pat)));
        return Some(r);
    }

    // |http:// 前缀规则
    if let Some(rest) = body.strip_prefix('|') {
        body = rest.to_string();
    }
    if body.contains('*') {
        if body.trim() == "*" {
            r.wild_all = true;
        }
        r.glob = Some(Arc::from(if r.match_case {
            body.clone()
        } else {
            body.to_ascii_lowercase()
        }));
        r.glob_path = false;
        return Some(r);
    }

    if body.starts_with("http://") || body.starts_with("https://") {
        r.sub = if r.match_case {
            body.clone()
        } else {
            body.to_ascii_lowercase()
        };
        return Some(r);
    }
    if is_domain(&body) {
        r.host = Some(Arc::from(body.to_ascii_lowercase()));
        return Some(r);
    }
    r.sub = if r.match_case {
        body
    } else {
        body.to_ascii_lowercase()
    };
    Some(r)
}

fn domain_regex_hit(expr: &str, host: &str) -> bool {
    use std::sync::OnceLock;
    static CACHE: OnceLock<Mutex<HashMap<String, Option<Regex>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = cache.lock().unwrap();
    let re = map
        .entry(expr.to_string())
        .or_insert_with(|| Regex::new(&format!("(?i){expr}")).ok());
    re.as_ref().map(|r| r.is_match(host)).unwrap_or(false)
}

impl Rule {
    fn domain_ok(&self, page: &str) -> bool {
        if self.domains_pos.is_empty()
            && self.domains_neg.is_empty()
            && self.domains_regex.is_empty()
            && self.domains_regex_neg.is_empty()
        {
            return true;
        }
        if self.domains_neg.iter().any(|d| suffix_hit(page, d)) {
            return false;
        }
        if self
            .domains_regex_neg
            .iter()
            .any(|e| domain_regex_hit(e, page))
        {
            return false;
        }
        if self.domains_pos.is_empty() && self.domains_regex.is_empty() {
            return true;
        }
        if self.domains_pos.iter().any(|d| suffix_hit(page, d)) {
            return true;
        }
        self.domains_regex.iter().any(|e| domain_regex_hit(e, page))
    }

    fn third_party_ok(&self, page_reg: &str, host_reg: &str) -> bool {
        if self.third_party == 0 {
            return true;
        }
        if page_reg.is_empty() {
            // 页面域未知（无 Referer、App 直连、Service Worker、预连接）时，
            // 既不能证明是第三方，也不能证明是第一方，两种语义都必须判不成立。
            // 旧逻辑对 $~3p 返回 true，导致 60-adguard_base.txt 里
            // `/assets/jquery/api100.js?type=$~3p` 这类没有 host 限定的路径规则
            // 在任意站点的直连请求上全部命中——v.qq.com 的 api100.js 被 403，
            // 播放器脚本缺失，页面白屏。
            return false;
        }
        let third = page_reg != host_reg;
        if self.third_party == 1 {
            third
        } else {
            !third
        }
    }

    fn to_ok(&self, host: &str, aliases: &[String]) -> bool {
        if self.to_pos.is_empty() && self.to_neg.is_empty() {
            return true;
        }
        if self.to_neg.iter().any(|d| host_any_hit(host, aliases, d)) {
            return false;
        }
        if self.to_pos.is_empty() {
            return true;
        }
        self.to_pos.iter().any(|d| host_any_hit(host, aliases, d))
    }

    fn media_like_url(&self, u: &UrlInfo) -> bool {
        let p = u.path_low.split('?').next().unwrap_or("");
        for suf in [
            ".mp4", ".m4v", ".mov", ".webm", ".mkv", ".flv", ".ts", ".m3u8", ".mpd", ".m4s",
            ".aac", ".m4a", ".mp3",
        ] {
            if p.ends_with(suf) {
                return true;
            }
        }
        for marker in [
            "/video/",
            "/videos/",
            "/tos/",
            "/obj/",
            "mime_type=video",
            "content_type=video",
            "format=mp4",
            "video%2f",
        ] {
            if u.path_low.contains(marker) {
                return true;
            }
        }
        false
    }

    fn matches(
        &self,
        u: &UrlInfo,
        page: &str,
        mask: u16,
        method_upper: &str,
        page_reg: &str,
        aliases: &[String],
    ) -> bool {
        // $mp4 是“返回空白视频”的重定向动作，不是扩展名过滤器；host-only
        // 规则必须加媒体门控，避免把同 host 的 JSON/API 重定向成空视频。
        if self.redirect == "blank-mp4" && mask & TYPE_MEDIA == 0 && !self.media_like_url(u) {
            return false;
        }
        if !self.type_ok(mask)
            || !self.method_ok(method_upper)
            || !self.domain_ok(page)
            || !self.third_party_ok(page_reg, &u.host_reg)
            || !self.to_ok(&u.host, aliases)
        {
            return false;
        }
        if self
            .denyallow
            .iter()
            .any(|d| host_any_hit(&u.host, aliases, d))
        {
            return false;
        }
        if let Some(g) = &self.glob {
            if let Some(host) = &self.host {
                if !host_any_hit(&u.host, aliases, host) {
                    return false;
                }
                return glob_match(g, &u.path_low, true, self.end_anchor);
            }
            return glob_match(g, &u.low, false, self.end_anchor);
        }
        if let Some(re) = &self.wild {
            let target = if self.match_case { &u.full } else { &u.low };
            return re.is_match(target);
        }
        if let Some(host) = &self.host {
            if !host_any_hit(&u.host, aliases, host) {
                return false;
            }
            if self.path_sub.is_empty() {
                return true;
            }
            if self.end_anchor {
                if self.match_case {
                    return u.path.ends_with(&self.path_sub);
                }
                return u.path_low.ends_with(&self.path_sub);
            }
            // `||host/ad/` 这类带路径的规则，AdGuard 语义是“路径从 / 开始匹配”，
            // 即 path 必须以规则路径为前缀。只有不带前导 / 的规则才退化为子串匹配。
            // 否则 "/df976...522ad/6b26..." 这种哈希尾部恰好含 "/ad/" 的正片会被误杀。
            let anchor_path = self.path_sub.starts_with('/');
            if self.match_case {
                return if anchor_path {
                    u.path.starts_with(&self.path_sub)
                } else {
                    u.path.contains(&self.path_sub)
                };
            }
            return if anchor_path {
                u.path_low.starts_with(&self.path_sub)
            } else {
                u.path_low.contains(&self.path_sub)
            };
        }
        if !self.sub.is_empty() {
            if self.end_anchor {
                if self.match_case {
                    return u.full.ends_with(&self.sub);
                }
                return u.low.ends_with(&self.sub);
            }
            if self.match_case {
                return u.full.contains(&self.sub);
            }
            return u.low.contains(&self.sub);
        }
        false
    }
}

/// ABP/AdGuard 的 `*` 通配匹配。`anchor_start` 表示模式必须从 text 开头，
/// `anchor_end` 表示模式必须吃到 text 末尾；两者都 false 时等价于子串搜索。
/// 用两个指针 + 最近星号回溯，避免为上万条通配规则各编译一个正则。
fn glob_match(pattern: &str, text: &str, anchor_start: bool, anchor_end: bool) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let mut pi = 0usize;
    let mut ti = 0usize;
    let mut star: Option<usize> = if anchor_start { None } else { Some(usize::MAX) };
    let mut star_ti = 0usize;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == t[ti] || (p[pi] == b'^' && t[ti] == b'/')) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(s) = star {
            pi = if s == usize::MAX { 0 } else { s + 1 };
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
        // 未锚定末尾时，模式匹配完就可以结束，后面多出来的 URL 尾巴不影响。
        if !anchor_end && pi == p.len() {
            return true;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

const COMMON_TOKENS: &[&str] = &[
    "http", "https", "www", "com", "html", "index", "static", "assets", "script", "image",
];

fn longest_token(s: &str) -> String {
    let mut best = String::new();
    let mut start = None;
    let bytes = s.as_bytes();
    for i in 0..=bytes.len() {
        let alnum = i < bytes.len() && (bytes[i] as char).is_ascii_alphanumeric();
        if alnum {
            if start.is_none() {
                start = Some(i);
            }
            continue;
        }
        if let Some(st) = start.take() {
            if i - st > best.len() {
                best = s[st..i].to_ascii_lowercase();
            }
        }
    }
    best
}

fn wildcard_token(src: &str) -> Option<String> {
    let body = src.strip_prefix("@@").unwrap_or(src);
    let body = body.split('$').next().unwrap_or(body);
    if body.starts_with('/') || body.contains("\\(") || body.contains('[') || body.contains('{') {
        return None;
    }
    let body = body.trim_matches(|c| c == '|' || c == '^');
    let mut best = String::new();
    for part in body.split('*') {
        let t = longest_token(part);
        if t.len() > best.len() {
            best = t;
        }
    }
    if best.len() < 4 || COMMON_TOKENS.contains(&best.as_str()) {
        None
    } else {
        Some(best)
    }
}

fn each_url_token(s: &str, mut f: impl FnMut(&str)) {
    let bytes = s.as_bytes();
    let mut start = None;
    for i in 0..=bytes.len() {
        let alnum = i < bytes.len() && (bytes[i] as char).is_ascii_alphanumeric();
        if alnum {
            if start.is_none() {
                start = Some(i);
            }
            continue;
        }
        if let Some(st) = start.take() {
            if i - st >= 4 {
                f(&s[st..i]);
            }
        }
    }
}

fn regex_literal_escape(c: u8) -> bool {
    matches!(
        c,
        b'.' | b'/' | b'-' | b'_' | b':' | b' ' | b'?' | b'=' | b'&' | b'%'
    )
}

fn regex_literal_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'/' | b'-' | b'_' | b':' | b'=' | b'&' | b'%')
}

fn regex_literal_prefix(src: &str) -> Option<String> {
    let body = src.strip_prefix("@@").unwrap_or(src);
    if !body.starts_with('/') {
        return None;
    }
    let close = body.rfind('/')?;
    if close == 0 {
        return None;
    }
    let mut pat = &body.as_bytes()[1..close];
    loop {
        if pat.starts_with(b"(?i)") {
            pat = &pat[4..];
            continue;
        }
        if pat.starts_with(b"(?-i)") {
            pat = &pat[5..];
            continue;
        }
        if pat.starts_with(b"^") {
            pat = &pat[1..];
            continue;
        }
        break;
    }
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < pat.len() {
        let c = pat[i];
        if c == b'\\' {
            if i + 1 >= pat.len() || !regex_literal_escape(pat[i + 1]) {
                break;
            }
            out.push(pat[i + 1]);
            i += 2;
            continue;
        }
        if c == b'(' || c == b'[' {
            break;
        }
        if c == b')' {
            break;
        }
        if c == b'|' {
            return None;
        }
        if c == b'?' || c == b'*' || c == b'{' {
            if !out.is_empty() {
                out.pop();
            }
            break;
        }
        if c == b'+' {
            break;
        }
        if regex_literal_byte(c) {
            out.push(c);
            i += 1;
            continue;
        }
        break;
    }
    let prefix = String::from_utf8(out).ok()?.to_ascii_lowercase();
    if prefix.len() < 4 || COMMON_TOKENS.contains(&prefix.as_str()) {
        return None;
    }
    Some(prefix)
}

fn rule_token(r: &Rule) -> Option<String> {
    if r.wild.is_some() {
        return wildcard_token(&r.src);
    }
    let t = longest_token(&r.sub);
    if t.len() < 4 || COMMON_TOKENS.contains(&t.as_str()) {
        None
    } else {
        Some(t)
    }
}

/// 从无法进入一级 token 索引的规则里再提取一次“必然出现”的字面量。
/// 只处理非正则规则和正则的 mandatory literal；任何可能被分支、可选量词
/// 绕过的字面量都不会进入索引，宁可放回兜底桶也不能漏拦。
fn fallback_required_token(r: &Rule) -> Option<String> {
    if r.wild.is_some() {
        return regex_mandatory_token(&r.src);
    }
    if r.glob.is_some() {
        return wildcard_token(&r.src);
    }
    let t = longest_token(&r.sub);
    if t.len() < 4 || COMMON_TOKENS.contains(&t.as_str()) {
        None
    } else {
        Some(t)
    }
}

fn fallback_literal_pattern(r: &Rule) -> Option<String> {
    if r.glob.is_some()
        || r.wild.is_some()
        || r.host.is_some()
        || r.match_case
        || r.sub.len() < 4
        || r.sub.is_empty()
    {
        return None;
    }
    let candidate = r.sub.trim_matches('^');
    if candidate.len() < 4
        || candidate
            .bytes()
            .any(|b| matches!(b, b'*' | b'|' | b'^' | b'@'))
    {
        return None;
    }
    Some(candidate.to_ascii_lowercase())
}

/// glob 规则（含 `*`/`?`）取最长的必然字面量片段。`*` 和 `?` 只会让
/// 片段之间可变，不会让片段本身消失；因此任一片段都能做 AC 预筛。
/// 含 `|` 的分支规则无法保证某个片段必现，直接放弃索引。
fn fallback_glob_literal(r: &Rule) -> Option<String> {
    if r.glob.is_none() || r.wild.is_some() {
        return None;
    }
    let body = r.src.strip_prefix("@@").unwrap_or(&r.src);
    let body = body.split('$').next().unwrap_or(body);
    if body.contains('|') || body.contains("\\(") || body.contains('[') {
        return None;
    }
    let mut best = String::new();
    for part in body.split('*') {
        for seg in part.split('?') {
            let s = seg.trim_matches('^');
            if s.len() > best.len()
                && s.len() >= 4
                && !s.bytes().any(|b| matches!(b, b'^' | b'@' | b'$'))
            {
                best = s.to_string();
            }
        }
    }
    let best = best.to_ascii_lowercase();
    if best.len() < 4 || COMMON_TOKENS.contains(&best.as_str()) {
        None
    } else {
        Some(best)
    }
}

fn domain_glob_anchor(d: &str) -> Option<String> {
    let d = d.trim().trim_matches('.').to_ascii_lowercase();
    if !d.contains('*') {
        return None;
    }
    // 只有最后一个 `*` 之后的部分才是所有匹配域名都必然带有的后缀。
    let tail = d.rsplit_once('*').map(|(_, t)| t).unwrap_or("");
    let tail = tail.trim_matches('.');
    if tail.len() < 4 || !tail.contains('.') {
        return None;
    }
    if !tail
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
    {
        return None;
    }
    Some(tail.to_string())
}

fn regex_mandatory_token(src: &str) -> Option<String> {
    let body = src.strip_prefix("@@").unwrap_or(src);
    if !body.starts_with('/') {
        return None;
    }
    let close = body.rfind('/')?;
    if close <= 1 {
        return None;
    }
    let pat = &body[1..close];
    let hir = regex_syntax::Parser::new().parse(pat).ok()?;
    let mut best = String::new();
    collect_mandatory_literal(&hir, &mut best);
    if best.len() < 4 || COMMON_TOKENS.contains(&best.as_str()) {
        None
    } else {
        Some(best)
    }
}

/// 收集“每个匹配都必然包含”的 ASCII 字母数字片段。
/// - Concat 的任意子表达式都是必然出现的；
/// - Capture 内部同样；
/// - Repetition 只有 min >= 1 时子表达式才必然出现；
/// - Alternation 一律不取，避免把某个分支的字面量当成全局必需。
fn collect_mandatory_literal(hir: &regex_syntax::hir::Hir, best: &mut String) {
    use regex_syntax::hir::HirKind;
    match hir.kind() {
        HirKind::Literal(lit) => {
            let bytes = lit.0.as_ref();
            let mut start = None;
            for i in 0..=bytes.len() {
                let alnum = i < bytes.len() && (bytes[i] as char).is_ascii_alphanumeric();
                if alnum {
                    if start.is_none() {
                        start = Some(i);
                    }
                    continue;
                }
                if let Some(st) = start.take() {
                    if i - st > best.len() {
                        *best = String::from_utf8_lossy(&bytes[st..i]).to_ascii_lowercase();
                    }
                }
            }
        }
        HirKind::Capture(cap) => collect_mandatory_literal(&cap.sub, best),
        HirKind::Repetition(rep) => {
            if rep.min >= 1 {
                collect_mandatory_literal(&rep.sub, best);
            }
        }
        HirKind::Concat(subs) => {
            for sub in subs {
                collect_mandatory_literal(sub, best);
            }
        }
        HirKind::Alternation(_) | HirKind::Class(_) | HirKind::Look(_) | HirKind::Empty => {}
    }
}

/// 对齐 Go RE2 的重复次数上限（默认 max_repeat=1000）：任何 `{m,n}` 的
/// 上限 n 超过 limit 都整条丢弃。Rust regex 本身不设该上限，会让
/// `.{700,1200}` 这类 RE2 会拒绝的规则被静默接受，导致双架构计数/行为漂移。
fn regex_repeat_ok(pat: &str, limit: u32) -> bool {
    let hir = match regex_syntax::Parser::new().parse(pat) {
        Ok(h) => h,
        Err(_) => return false,
    };
    fn walk(hir: &regex_syntax::hir::Hir, limit: u32) -> bool {
        use regex_syntax::hir::HirKind;
        match hir.kind() {
            HirKind::Repetition(rep) => {
                if let Some(max) = rep.max {
                    if max > limit {
                        return false;
                    }
                }
                walk(&rep.sub, limit)
            }
            HirKind::Capture(cap) => walk(&cap.sub, limit),
            HirKind::Concat(subs) | HirKind::Alternation(subs) => {
                subs.iter().all(|h| walk(h, limit))
            }
            HirKind::Literal(_)
            | HirKind::Class(_)
            | HirKind::Look(_)
            | HirKind::Empty => true,
        }
    }
    walk(&hir, limit)
}

struct RegexPrefixIndex {
    ac: AhoCorasick,
    by_pattern: Vec<Vec<usize>>,
}

/// 每线程复用的候选位图。候选规则按规则下标去重，最后按位图升序遍历，
/// 既省掉每请求 `sort_unstable + dedup`，也避免反复扩容 `Vec<usize>`。
#[derive(Default)]
struct CandidateBits {
    words: Vec<u64>,
    raw: usize,
}

impl CandidateBits {
    fn reset(&mut self, rules: usize) {
        self.words.clear();
        self.words.resize(rules.saturating_add(63) / 64, 0);
        self.raw = 0;
    }
    fn insert(&mut self, idx: usize) {
        if idx / 64 < self.words.len() {
            self.words[idx / 64] |= 1u64 << (idx % 64);
        }
    }
    fn insert_count(&mut self, idx: usize) {
        self.raw += 1;
        self.insert(idx);
    }
    fn insert_slice(&mut self, ids: &[usize]) {
        self.raw += ids.len();
        for &idx in ids {
            self.insert(idx);
        }
    }
    fn for_each(&self, mut f: impl FnMut(usize)) {
        for (wi, &word) in self.words.iter().enumerate() {
            if word == 0 {
                continue;
            }
            let mut bits = word;
            while bits != 0 {
                let bit = bits.trailing_zeros() as usize;
                f(wi * 64 + bit);
                bits &= bits - 1;
            }
        }
    }
}

thread_local! {
    static CAND_BITS: RefCell<CandidateBits> = RefCell::new(CandidateBits::default());
}

/// 短字面量/带标点的兜底规则用同一个 AC 扫一遍 URL，避免逐条 contains。
struct LiteralIndex {
    ac: AhoCorasick,
    by_pattern: Vec<Vec<usize>>,
}

impl LiteralIndex {
    fn build(entries: Vec<(String, Vec<usize>)>) -> Option<Self> {
        if entries.is_empty() {
            return None;
        }
        let mut ac_builder = AhoCorasick::builder();
        ac_builder.ascii_case_insensitive(false);
        let patterns: Vec<&str> = entries.iter().map(|(p, _)| p.as_str()).collect();
        let ac = ac_builder.build(&patterns).ok()?;
        Some(Self {
            ac,
            by_pattern: entries.into_iter().map(|(_, v)| v).collect(),
        })
    }

    fn candidates(&self, low: &str, out: &mut CandidateBits) -> usize {
        let mut n = 0usize;
        for m in self.ac.find_overlapping_iter(low) {
            if let Some(v) = self.by_pattern.get(m.pattern().as_usize()) {
                n += v.len();
                out.insert_slice(v);
            }
        }
        n
    }
}

impl RegexPrefixIndex {
    fn candidates(&self, low: &str, out: &mut CandidateBits) {
        for m in self.ac.find_overlapping_iter(low) {
            if let Some(v) = self.by_pattern.get(m.pattern().as_usize()) {
                out.insert_slice(v);
            }
        }
    }
}

const MASK_SLOTS: [u16; 13] = [
    0,
    TYPE_DOCUMENT,
    TYPE_SUBDOCUMENT,
    TYPE_SCRIPT,
    TYPE_STYLESHEET,
    TYPE_IMAGE,
    TYPE_FONT,
    TYPE_MEDIA,
    TYPE_OBJECT,
    TYPE_XHR,
    TYPE_PING,
    TYPE_WEBSOCKET,
    TYPE_OTHER,
];

fn mask_slot(mask: u16) -> Option<usize> {
    MASK_SLOTS.iter().position(|m| *m == mask)
}

fn cache_shard(key: u128) -> usize {
    let h = (key as u64) ^ ((key >> 64) as u64);
    (h as usize) & 7
}

#[derive(Default)]
struct MatchCacheShard {
    map: HashMap<u128, Arc<MatchResult>>,
    keys: VecDeque<u128>,
}

fn generic_mod_rule(r: &Rule) -> bool {
    r.wild_all
        && !r.exception
        && !r.important
        && r.host.is_none()
        && r.path_sub.is_empty()
        && r.sub.is_empty()
        && r.third_party == 0
        && r.methods.is_empty()
        && r.methods_neg.is_empty()
        && r.domains_pos.is_empty()
        && r.domains_neg.is_empty()
        && r.domains_regex.is_empty()
        && r.domains_regex_neg.is_empty()
        && r.to_pos.is_empty()
        && r.to_neg.is_empty()
        && r.denyallow.is_empty()
        && r.replace.is_none()
        && r.url_transform.is_none()
        && r.redirect.is_empty()
        && r.csp.is_empty()
        && r.permissions.is_empty()
        && !r.inline_script
        && !r.inline_font
        && !r.strip_set_cookie
        && !r.webrtc
        && r.is_modifier()
}

fn merge_generic_mod(dst: &mut MatchResult, r: &Rule) {
    if dst.rule.is_empty() {
        dst.rule = r.src.clone();
    }
    dst.remove_params.extend(r.remove_params.iter().cloned());
    dst.remove_cookies.extend(r.remove_cookies.iter().cloned());
    dst.remove_headers.extend(r.remove_headers.iter().cloned());
}

/// 域名索引的 FST 后端。FST 只保存域名 -> 规则组 id，真正的规则 id 列表
/// 仍放在 groups；FST 是紧凑的只读字节，可 mmap，多个进程能共享物理页。
enum FstData {
    Owned(Vec<u8>),
    Mapped(Arc<memmap2::Mmap>),
}

impl AsRef<[u8]> for FstData {
    fn as_ref(&self) -> &[u8] {
        match self {
            FstData::Owned(v) => v.as_ref(),
            FstData::Mapped(m) => m.as_ref(),
        }
    }
}

pub struct DomainIndex {
    map: fst::Map<FstData>,
    groups: Vec<Vec<usize>>,
}

impl DomainIndex {
    fn empty() -> Self {
        let bytes = fst::MapBuilder::memory().into_inner().unwrap_or_default();
        let map = fst::Map::new(FstData::Owned(bytes));
        Self {
            map: map.unwrap_or_else(|_| fst::Map::new(FstData::Owned(Vec::new())).unwrap()),
            groups: Vec::new(),
        }
    }

    fn build_cached(entries: Vec<(String, Vec<usize>)>, key: Option<u64>) -> Self {
        if let Some(key) = key {
            let base = std::env::var_os("NETSANITIZER_FST_CACHE")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| std::path::PathBuf::from("/tmp/netsanitizer-fst-cache"));
            let fst = base.join(format!("{:016x}.fst", key));
            let grp = base.join(format!("{:016x}.groups", key));
            if let Some(idx) = Self::load_cached(&fst, &grp) {
                return idx;
            }
            let built = Self::build(entries);
            let _ = std::fs::create_dir_all(&base);
            if built.save_cached(&fst, &grp).is_ok() {
                // 丢弃 Owned 数据，重新 mmap，避免每个进程各留一份 FST。
                if let Some(idx) = Self::load_cached(&fst, &grp) {
                    return idx;
                }
            }
            return built;
        }
        Self::build(entries)
    }

    fn save_cached(
        &self,
        fst_path: &std::path::Path,
        grp_path: &std::path::Path,
    ) -> std::io::Result<()> {
        let tmp = fst_path.with_extension("fst.tmp");
        std::fs::write(&tmp, self.map.as_fst().as_bytes())?;
        std::fs::rename(&tmp, fst_path)?;
        let mut out = Vec::with_capacity(self.groups.len() * 8);
        for g in &self.groups {
            out.extend_from_slice(&(g.len() as u32).to_le_bytes());
            for id in g {
                out.extend_from_slice(&(*id as u32).to_le_bytes());
            }
        }
        let tmp = grp_path.with_extension("groups.tmp");
        std::fs::write(&tmp, &out)?;
        std::fs::rename(&tmp, grp_path)?;
        Ok(())
    }

    fn load_cached(fst_path: &std::path::Path, grp_path: &std::path::Path) -> Option<Self> {
        let data = std::fs::read(grp_path).ok()?;
        let mut groups = Vec::new();
        let mut at = 0usize;
        while at + 4 <= data.len() {
            let n = u32::from_le_bytes(data[at..at + 4].try_into().ok()?) as usize;
            at += 4;
            if at + n * 4 > data.len() {
                return None;
            }
            let mut g = Vec::with_capacity(n);
            for _ in 0..n {
                g.push(u32::from_le_bytes(data[at..at + 4].try_into().ok()?) as usize);
                at += 4;
            }
            groups.push(g);
        }
        let f = std::fs::File::open(fst_path).ok()?;
        let mmap = unsafe { memmap2::Mmap::map(&f).ok()? };
        let map = fst::Map::new(FstData::Mapped(Arc::new(mmap))).ok()?;
        if map.len() != groups.len() {
            return None;
        }
        Some(Self { map, groups })
    }

    fn build(mut entries: Vec<(String, Vec<usize>)>) -> Self {
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let mut builder = fst::MapBuilder::memory();
        let mut groups: Vec<Vec<usize>> = Vec::with_capacity(entries.len());
        for (key, mut ids) in entries {
            ids.sort_unstable();
            ids.dedup();
            let id = groups.len() as u64;
            if builder.insert(key.as_bytes(), id).is_err() {
                continue;
            }
            groups.push(ids);
        }
        let bytes = match builder.into_inner() {
            Ok(b) => b,
            Err(_) => return Self::empty(),
        };
        let map = match fst::Map::new(FstData::Owned(bytes)) {
            Ok(m) => m,
            Err(_) => return Self::empty(),
        };
        Self { map, groups }
    }

    fn lookup(&self, key: &str) -> Option<&[usize]> {
        self.map
            .get(key.as_bytes())
            .and_then(|id| self.groups.get(id as usize))
            .map(|v| v.as_slice())
    }

    /// 从已构建的 FST 文件 mmap 加载；调用方需要保证 groups 的顺序与文件一致。
    /// 当前运行路径默认直接构建，保留该入口供后续离线快照复用。
    #[allow(dead_code)]
    fn mmap(path: &std::path::Path, groups: Vec<Vec<usize>>) -> std::io::Result<Self> {
        let f = std::fs::File::open(path)?;
        let mmap = unsafe { memmap2::Mmap::map(&f)? };
        let map = fst::Map::new(FstData::Mapped(Arc::new(mmap)))
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        Ok(Self { map, groups })
    }
}

/// 热路径可观测性快照。所有字段都是累计值；P50/P95/P99 由指数直方图近似，
/// 用于判断 p99 是否在预算内，不用于精确计费。
#[derive(Default, Clone, Debug)]
pub struct MatchMetrics {
    pub cache_base_hits: usize,
    pub cache_evictions: u64,
    pub cache_hit_avg_ns: u64,
    pub match_ops: u64,
    pub match_avg_ns: u64,
    pub match_p50_ns: u64,
    pub match_p95_ns: u64,
    pub match_p99_ns: u64,
    pub candidates_total: usize,
    pub rules_evaluated: usize,
    pub fallback_unindexed: usize,
}

/// 第一引擎规则集合。
pub struct RuleSet {
    pub rules: Vec<Rule>,
    pub cosmetic: crate::cosmetic::CosmeticSet,
    hide_off: HashSet<String>,
    gen_off: HashSet<String>,
    spec_off: HashSet<String>,
    webrtc_all: bool,
    webrtc_pages: HashSet<String>,
    webrtc_except: HashSet<String>,
    block: HashMap<String, String>,
    allow: HashSet<String>,
    // 域名例外不能在存在 $important 阻断时提前返回；记录所有可能出现
    // important 阻断的 host 后缀，与 Go 的 importantHost 语义保持一致。
    important_host: HashSet<String>,
    host_index: DomainIndex,
    index_key: Option<u64>,
    general: Vec<usize>,
    token_index: HashMap<String, Vec<usize>>,
    #[cfg(feature = "hyperscan")]
    hs_index: Option<std::sync::Arc<crate::hs::HsIndex>>,
    fallback: Vec<usize>,
    // fallback 规则里仍然能提取出“必然出现”的字面量时，放进二级 token 索引；
    // 只按页面域名生效的规则放进页面域名索引；都提取不出来的才进入按资源
    // 类型分桶的兜底扫描。
    fallback_token_index: HashMap<String, Vec<usize>>,
    fallback_domain_index: HashMap<String, Vec<usize>>,
    // 带通配符的 domains_pos：提取最后一个 `*` 之后的安全后缀作为键。
    // 例如 `ads*.example.com` 用 `example.com` 做页面域名后缀索引。
    fallback_domain_glob_index: HashMap<String, Vec<usize>>,
    fallback_literal_index: Option<LiteralIndex>,
    fallback_by_mask: [Vec<usize>; 13],
    fallback_unindexed: Vec<usize>,
    // `*$removeparam=...` 这类通用修饰符已经按资源类型预合并到 generic_mods，
    // 常规请求不需要再逐条进入候选位图；只有 dest 无法落桶时才回退到这里。
    generic_unindexed: Vec<usize>,
    generic_mods: [Option<MatchResult>; 13],
    generic_indices: HashSet<usize>,
    generic_bits: Vec<u64>,
    regex_prefix: Option<RegexPrefixIndex>,
    // 归一化后的整行哈希，用于跨订阅去重。63k 条约 0.5MB，远小于重复规则对象。
    seen_rules: HashSet<u64>,
    badf: HashSet<String>,
    cache: Vec<RwLock<MatchCacheShard>>,
    cache_hits: AtomicUsize,
    cache_misses: AtomicUsize,
    cache_base_hits: AtomicUsize,
    cache_hit_ns: AtomicU64,
    cache_hit_ops: AtomicU64,
    cache_evictions: AtomicU64,
    fallback_candidates: AtomicUsize,
    candidates_total: AtomicUsize,
    rules_evaluated: AtomicUsize,
    match_ops: AtomicU64,
    match_ns: AtomicU64,
    match_hist: [AtomicU64; MATCH_BUCKETS],
    pub count: usize,
    pub net_count: usize,
    pub rejected: usize,
    pub rejected_samples: Vec<String>,
}

impl Default for RuleSet {
    fn default() -> Self {
        Self::new()
    }
}

/// DNS 前置阻断的三态判定结果（见 `RuleSet::dns_verdict`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsVerdict {
    /// 纯域名表里没有任何规则命中。
    None,
    /// 命中 `@@` 例外，DNS-only 表也不得再拦（跨层放行一致）。
    Allow,
    /// 命中阻断规则（值为规则来源行）。
    Block(String),
}

impl RuleSet {
    pub fn new() -> Self {
        Self {
            rules: vec![],
            cosmetic: crate::cosmetic::CosmeticSet::new(),
            hide_off: HashSet::new(),
            gen_off: HashSet::new(),
            spec_off: HashSet::new(),
            webrtc_all: false,
            webrtc_pages: HashSet::new(),
            webrtc_except: HashSet::new(),
            block: HashMap::new(),
            allow: HashSet::new(),
            important_host: HashSet::new(),
            host_index: DomainIndex::empty(),
            index_key: None,
            general: vec![],
            token_index: HashMap::new(),
            #[cfg(feature = "hyperscan")]
            hs_index: None,
            fallback: vec![],
            fallback_token_index: HashMap::new(),
            fallback_domain_index: HashMap::new(),
            fallback_domain_glob_index: HashMap::new(),
            fallback_literal_index: None,
            fallback_by_mask: std::array::from_fn(|_| Vec::new()),
            fallback_unindexed: Vec::new(),
            generic_unindexed: Vec::new(),
            generic_mods: std::array::from_fn(|_| None),
            generic_indices: HashSet::new(),
            generic_bits: Vec::new(),
            regex_prefix: None,
            seen_rules: HashSet::new(),
            badf: HashSet::new(),
            cache: (0..8)
                .map(|_| RwLock::new(MatchCacheShard::default()))
                .collect(),
            cache_hits: AtomicUsize::new(0),
            cache_misses: AtomicUsize::new(0),
            cache_base_hits: AtomicUsize::new(0),
            cache_hit_ns: AtomicU64::new(0),
            cache_hit_ops: AtomicU64::new(0),
            cache_evictions: AtomicU64::new(0),
            fallback_candidates: AtomicUsize::new(0),
            candidates_total: AtomicUsize::new(0),
            rules_evaluated: AtomicUsize::new(0),
            match_ops: AtomicU64::new(0),
            match_ns: AtomicU64::new(0),
            match_hist: std::array::from_fn(|_| AtomicU64::new(0)),
            count: 0,
            net_count: 0,
            rejected: 0,
            rejected_samples: Vec::new(),
        }
    }

    pub fn clear(&mut self) {
        *self = Self::new();
    }

    pub fn add_line(&mut self, line: &str) {
        let line = line.trim().trim_start_matches('\u{feff}');
        if line.is_empty() {
            return;
        }
        if line.starts_with('!') || line.starts_with('#') || line.starts_with('[') {
            return;
        }
        // 多份订阅常有大量重复行；整行去重后再解析，直接省掉重复 Rule 对象。
        let mut h = std::collections::hash_map::DefaultHasher::new();
        line.hash(&mut h);
        if !self.seen_rules.insert(h.finish()) {
            return;
        }
        // 元素隐藏先于网络规则解析（## / #@# / #?#）
        if self.cosmetic.add_line(line) {
            return;
        }
        let exception = line.starts_with("@@");
        let body = line.strip_prefix("@@").unwrap_or(&line);

        // 以 `$` 开头的纯修饰符规则里，有一部分是真正能落地的动作
        // （`$webrtc,domain=…`、`$csp=…,domain=…`、`$removeparam=…,domain=…`）。
        // 先按规则解析一次：解析出动作就收下；`$popup`/`$3p` 这类纯类型修饰
        // 仍然保留 disabled 占位，既移出候选又不打乱规则索引。
        if body.starts_with('$') {
            let idx = self.rules.len();
            // `$csp=…,badfilter` 这类是"撤销对应规则"，本身绝不能再落地执行。
            let has_badfilter = body
                .to_ascii_lowercase()
                .split(',')
                .any(|t| t.trim().trim_start_matches('~') == "badfilter");
            if !has_badfilter {
                if let Some(r) = parse_net_rule(line, idx) {
                    if r.is_modifier() {
                        if r.webrtc {
                            if r.exception {
                                for d in &r.domains_pos {
                                    self.webrtc_except.insert(d.clone());
                                }
                            } else if r.domains_pos.is_empty() {
                                self.webrtc_all = true;
                            } else {
                                for d in &r.domains_pos {
                                    self.webrtc_pages.insert(d.clone());
                                }
                            }
                        }
                        self.rules.push(r);
                        self.net_count += 1;
                        return;
                    }
                }
            }
            self.rules.push(Rule {
                index: idx,
                src: line.to_string(),
                disabled: true,
                exception: line.starts_with("@@"),
                important: false,
                match_case: false,
                third_party: 0,
                type_mask: 0,
                type_neg: 0,
                methods: CompactList::new(),
                methods_neg: CompactList::new(),
                domains_pos: CompactList::new(),
                domains_neg: CompactList::new(),
                domains_regex: CompactList::new(),
                domains_regex_neg: CompactList::new(),
                host: None,
                path_sub: String::new(),
                sub: String::new(),
                glob: None,
                glob_path: false,
                end_anchor: false,
                wild: None,
                wild_all: false,
                replace: None,
                redirect: String::new(),
                remove_params: CompactList::new(),
                remove_cookies: CompactList::new(),
                remove_headers: CompactList::new(),
                csp: String::new(),
                permissions: String::new(),
                url_transform: None,
                inline_script: false,
                inline_font: false,
                to_pos: CompactList::new(),
                to_neg: CompactList::new(),
                strip_set_cookie: false,
                set_cookie_names: CompactList::new(),
                json_prune: CompactList::new(),
                webrtc: false,
                sni: false,
                denyallow: CompactList::new(),
                hls: CompactList::new(),
            });
            return;
        }

        if let Some((host, kind)) = parse_cosmetic_control(&line) {
            match kind.as_str() {
                "elemhide" => {
                    self.hide_off.insert(host);
                }
                "generichide" => {
                    self.gen_off.insert(host);
                }
                "specifichide" => {
                    self.spec_off.insert(host);
                }
                _ => {}
            }
            return;
        }
        if let Some(key) = badfilter_key(line) {
            self.badf.insert(key);
            return;
        }

        let mut fields = body.split_whitespace();
        let f0 = fields.next();
        let f1 = fields.next();
        if let (Some(f0), Some(f1)) = (f0, f1) {
            if matches!(f0, "0.0.0.0" | "127.0.0.1" | "::") && is_domain(&f1.to_ascii_lowercase()) {
                self.add_domain(f1, exception, line);
                return;
            }
        } else if let Some(f0) = f0 {
            if is_domain(&f0.to_ascii_lowercase()) {
                self.add_domain(f0, exception, line);
                return;
            }
        }

        let idx = self.rules.len();
        let Some(r) = parse_net_rule(line, idx) else {
            self.rejected += 1;
            // 只记录"真正需要对齐的解析差异"样本，跳过 $stealth/$jsinject 页面级
            // 例外、$app（路由器侧客观无法实现）、badfilter 这三类已知口径差异，
            // 避免把 addPageControl 消费的页面开关误当成计数缺口。
            let low = line.to_ascii_lowercase();
            let interesting = !low.contains("$stealth")
                && !low.contains("$jsinject")
                && !low.contains("$app=")
                && !low.contains("badfilter");
            if interesting && self.rejected_samples.len() < 30 {
                self.rejected_samples.push(line.to_string());
            }
            return;
        };
        if r.important && !r.exception {
            if let Some(host) = &r.host {
                self.important_host.insert(host.to_ascii_lowercase());
            }
        }
        // `$~3p`/`$first-party` 这类“第一方”语义规则必须能定位到具体站点才能生效：
        // host 锚点、$domain、$to 任意一个都没有时，规则退化成“任何站点上同域命中
        // 该路径就拦”，等价于对全网所有同域资源做路径拦截。规则源里就有一批这样的
        // 残规则（如 `/assets/jquery/api100.js?type=$~3p`，来源 60-adguard_base.txt），
        // 会把 v.qq.com 自己的 api100.js 判成“第一方广告”403，播放器脚本缺失白屏。
        // 这里按“解析不确定”拒收并计数，和 `$app=` 丢弃同一类治理，不是白名单。
        if r.third_party == 2
            && r.host.is_none()
            && r.domains_pos.is_empty()
            && r.domains_neg.is_empty()
            && r.domains_regex.is_empty()
            && r.domains_regex_neg.is_empty()
            && r.to_pos.is_empty()
            && r.to_neg.is_empty()
        {
            self.rejected += 1;
            if self.rejected_samples.len() < 30 {
                self.rejected_samples.push(line.to_string());
            }
            return;
        }
        if let Some(host) = &r.host {
            if r.path_sub.is_empty()
                && r.wild.is_none()
                && r.glob.is_none()
                && r.type_mask == 0
                && r.type_neg == 0
                && !r.important
                && !r.is_modifier()
                && !r.sni
                && r.methods.is_empty()
                && r.methods_neg.is_empty()
                && r.third_party == 0
                && r.domains_pos.is_empty()
                && r.domains_neg.is_empty()
                && r.denyallow.is_empty()
                && r.to_pos.is_empty()
                && r.to_neg.is_empty()
            {
                self.add_domain(host, exception, &line);
                return;
            }
        }
        if r.webrtc {
            if r.exception {
                for d in &r.domains_pos {
                    self.webrtc_except.insert(d.clone());
                }
            } else if r.domains_pos.is_empty() {
                self.webrtc_all = true;
            } else {
                for d in &r.domains_pos {
                    self.webrtc_pages.insert(d.clone());
                }
            }
        }
        self.rules.push(r);
        self.net_count += 1;
    }

    fn add_domain(&mut self, raw: &str, exception: bool, src: &str) {
        let lowered = raw.trim().to_ascii_lowercase();
        let mut d = lowered.as_str();
        d = d.strip_prefix("||").unwrap_or(d);
        d = d.strip_suffix('^').unwrap_or(d);
        d = d.trim_matches('/');
        d = d.strip_prefix("*.").unwrap_or(d);
        if let Some(i) = d.find(['^', '/']) {
            d = &d[..i];
        }
        if d.is_empty() || !is_domain(d) {
            return;
        }
        if exception {
            self.allow.insert(d.to_string());
        } else if !self.block.contains_key(d) {
            self.block.insert(d.to_string(), src.to_string());
            self.count += 1;
        }
    }

    pub fn load_lines(&mut self, text: &str) {
        for line in text.lines() {
            self.add_line(line);
        }
    }

    fn warm_regex(&self) {
        if std::env::var("NETSANITIZER_WARM_REGEX").ok().as_deref() == Some("0") {
            return;
        }
        let mut n = 0usize;
        for r in &self.rules {
            if let Some(w) = &r.wild {
                w.ensure_compiled();
                n += 1;
            }
        }
        if std::env::var_os("NETSANITIZER_PROFILE_TIMING").is_some() {
            eprintln!("regex warmup: rules={n} compiled={}", regex_compiled());
        }
    }

    pub fn load_dir(&mut self, dir: &std::path::Path) -> std::io::Result<()> {
        reset_regex_compiled();
        let mut entries: Vec<_> = std::fs::read_dir(dir)?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.is_file())
            .collect();
        entries.sort();
        let t0 = std::time::Instant::now();
        {
            use std::hash::{Hash, Hasher};
            let mut h = std::collections::hash_map::DefaultHasher::new();
            0x41444b48u64.hash(&mut h); // 缓存格式版本；规则/索引语义变更时递增
            for p in &entries {
                p.file_name().hash(&mut h);
                if let Ok(m) = std::fs::metadata(p) {
                    m.len().hash(&mut h);
                    if let Ok(t) = m.modified() {
                        if let Ok(d) = t.duration_since(std::time::UNIX_EPOCH) {
                            d.as_secs().hash(&mut h);
                            d.subsec_nanos().hash(&mut h);
                        }
                    }
                }
            }
            self.index_key = Some(h.finish());
        }
        for p in entries {
            let ext = p
                .extension()
                .and_then(|x| x.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if !matches!(ext.as_str(), "txt" | "list") {
                continue;
            }
            let text = std::fs::read_to_string(&p)?;
            self.load_lines(&text);
        }
        let t1 = std::time::Instant::now();
        self.finalize();
        self.warm_regex();
        if std::env::var_os("NETSANITIZER_PROFILE_TIMING").is_some() {
            eprintln!("parse={:?} finalize={:?}", t1 - t0, t1.elapsed());
        }
        Ok(())
    }

    pub fn finalize(&mut self) {
        if !self.badf.is_empty() {
            // 先统计将被 badfilter 撤销的"真实网络规则"数：disabled 占位只是
            // 为了稳定索引，从未计入 net_count，不能在这里一起减，否则 net_count
            // 会被规则总数（含占位）污染，导致与 Go 的 CountNet 口径对不上。
            let removed_net = self
                .rules
                .iter()
                .filter(|r| !r.disabled && self.badf.contains(&norm_rule_key(&r.src)))
                .count();
            self.rules
                .retain(|r| !self.badf.contains(&norm_rule_key(&r.src)));
            let bad = |s: &str| self.badf.contains(&norm_rule_key(s));
            let dead: Vec<String> = self
                .block
                .iter()
                .filter(|(_, src)| bad(src))
                .map(|(h, _)| h.clone())
                .collect();
            for h in dead {
                self.block.remove(&h);
                self.count = self.count.saturating_sub(1);
            }
            self.allow.retain(|s| !bad(s));
            self.net_count = self.net_count.saturating_sub(removed_net);
        }
        self.cosmetic.rebuild_generic();
        self.rebuild_index();
    }

    fn rebuild_index(&mut self) {
        self.general.clear();
        self.token_index.clear();
        #[cfg(feature = "hyperscan")]
        {
            self.hs_index = None;
        }
        self.fallback.clear();
        self.fallback_token_index.clear();
        self.fallback_domain_index.clear();
        self.fallback_domain_glob_index.clear();
        self.fallback_by_mask = std::array::from_fn(|_| Vec::new());
        self.fallback_unindexed.clear();
        self.generic_unindexed.clear();
        self.generic_mods = std::array::from_fn(|_| None);
        self.generic_indices.clear();
        self.generic_bits.clear();
        self.regex_prefix = None;
        let mut prefix_rules: HashMap<String, Vec<usize>> = HashMap::new();
        let mut hosts: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, r) in self.rules.iter().enumerate() {
            if r.disabled {
                continue;
            }
            if let Some(host) = &r.host {
                hosts.entry(host.to_string()).or_default().push(i);
                continue;
            }
            self.general.push(i);

            // `*$removeparam=...` 这类规则对指定资源类型总是成立。把它们预先合并成
            // 每个资源类型对应的一份结果，匹配时不再逐条进入 candidates。
            if generic_mod_rule(r) {
                self.generic_indices.insert(i);
                // 预合并结果已写进 generic_mods；常规掩码请求不再把这类规则
                // 放进候选位图，避免每条请求白扫 100+ 个通用规则。
                self.generic_unindexed.push(i);
                for slot in 0..MASK_SLOTS.len() {
                    if r.type_ok(MASK_SLOTS[slot]) {
                        let dst = self.generic_mods[slot].get_or_insert_with(MatchResult::default);
                        merge_generic_mod(dst, r);
                    }
                }
                continue;
            }

            if let Some(tok) = rule_token(r) {
                self.token_index.entry(tok).or_default().push(i);
            } else if let Some(prefix) = regex_literal_prefix(&r.src) {
                prefix_rules.entry(prefix).or_default().push(i);
            } else {
                self.fallback.push(i);
            }
        }

        // generic 规则在候选循环里要反复判断；HashSet 查询换成位图，
        // 每次候选只做一次数组索引，避免 SipHash 开销。
        self.generic_bits = vec![0u64; (self.rules.len().saturating_add(63)) / 64];
        for &i in &self.generic_indices {
            if i / 64 < self.generic_bits.len() {
                self.generic_bits[i / 64] |= 1u64 << (i % 64);
            }
        }

        // 按 Sec-Fetch-Dest 分桶。type_ok 只是第一个廉价判断，却能把大量
        // `$doc` / `$script` / `$xhr` 规则从无关请求里剔掉。
        let mut literal_entries: HashMap<String, Vec<usize>> = HashMap::new();
        for &i in &self.fallback {
            let r = &self.rules[i];
            let no_index = std::env::var_os("NETSANITIZER_NO_FALLBACK_INDEX").is_some();
            let tok = if no_index {
                None
            } else {
                fallback_required_token(r)
            };
            if let Some(tok) = tok {
                self.fallback_token_index.entry(tok).or_default().push(i);
                continue;
            }
            // domain=... 规则只在页面域名上生效。把正向域名作为二级索引，
            // 请求时按页面 host 的后缀查找，避免每次请求都扫全部域名规则。
            // 只要有一个通配域名或域名正则，就退回兜底，保证不漏拦。
            if !no_index
                && std::env::var_os("NETSANITIZER_NO_FALLBACK_DOMAIN_INDEX").is_none()
                && !r.domains_pos.is_empty()
                && r.domains_regex.is_empty()
                && r.domains_pos.iter().all(|d| !d.contains('*'))
            {
                for d in &r.domains_pos {
                    self.fallback_domain_index
                        .entry(d.clone())
                        .or_default()
                        .push(i);
                }
                continue;
            }
            // 带通配符的 domain 锚点：只取最后一个 `*` 之后的安全后缀。
            // 这样 `ads*.example.com` 仍能在页面 host 上做后缀预筛，不必每次扫兜底桶。
            if !no_index
                && std::env::var_os("NETSANITIZER_NO_FALLBACK_DOMAIN_INDEX").is_none()
                && !r.domains_pos.is_empty()
                && r.domains_regex.is_empty()
                && r.domains_pos.iter().any(|d| d.contains('*'))
            {
                let mut anchors = Vec::with_capacity(r.domains_pos.len());
                let mut all_anchorable = true;
                for d in &r.domains_pos {
                    if d.contains('*') {
                        match domain_glob_anchor(d) {
                            Some(a) => anchors.push(a),
                            None => {
                                all_anchorable = false;
                                break;
                            }
                        }
                    } else {
                        anchors.push(d.clone());
                    }
                }
                if all_anchorable && !anchors.is_empty() {
                    for a in anchors {
                        self.fallback_domain_glob_index
                            .entry(a)
                            .or_default()
                            .push(i);
                    }
                    continue;
                }
            }
            if !no_index {
                if let Some(pat) = fallback_literal_pattern(r) {
                    literal_entries.entry(pat).or_default().push(i);
                    continue;
                }
                if let Some(pat) = fallback_glob_literal(r) {
                    literal_entries.entry(pat).or_default().push(i);
                    continue;
                }
            }
            self.fallback_unindexed.push(i);
            for slot in 0..MASK_SLOTS.len() {
                if r.type_ok(MASK_SLOTS[slot]) {
                    self.fallback_by_mask[slot].push(i);
                }
            }
        }
        self.fallback_literal_index = LiteralIndex::build(literal_entries.into_iter().collect());
        if std::env::var_os("NETSANITIZER_PROFILE_TIMING").is_some() {
            let unindexed_rules = self.fallback_unindexed.len();
            eprintln!(
                "fallback_index: rules={} indexed={} unindexed={} tokens={} domains={} globdomains={} literals={}",
                self.fallback.len(),
                self.fallback.len().saturating_sub(unindexed_rules),
                unindexed_rules,
                self.fallback_token_index.len(),
                self.fallback_domain_index.len(),
                self.fallback_domain_glob_index.len(),
                self.fallback_literal_index
                    .as_ref()
                    .map(|l| l.by_pattern.len())
                    .unwrap_or(0)
            );
            if std::env::var_os("NETSANITIZER_DEBUG_UNINDEXED").is_some() {
                let mut shown = 0usize;
                for &i in &self.fallback_unindexed {
                    if self.generic_indices.contains(&i) {
                        continue;
                    }
                    eprintln!("unindexed[{}]: {}", shown, self.rules[i].src);
                    shown += 1;
                    if shown >= 40 {
                        break;
                    }
                }
            }
        }

        self.host_index = DomainIndex::build_cached(hosts.into_iter().collect(), self.index_key);
        #[cfg(feature = "hyperscan")]
        if std::env::var("NETSANITIZER_HS").ok().as_deref() == Some("1") {
            let mut merged = self.token_index.clone();
            for (k, v) in &self.fallback_token_index {
                merged
                    .entry(k.clone())
                    .or_default()
                    .extend(v.iter().copied());
            }
            let entries: Vec<(String, Vec<usize>)> = merged.into_iter().collect();
            self.hs_index = crate::hs::HsIndex::build(&entries);
            match &self.hs_index {
                Some(_) => eprintln!("hyperscan: enabled tokens={}", entries.len()),
                None => eprintln!("hyperscan: build failed, fallback to token scan"),
            }
        }
        if !prefix_rules.is_empty() {
            let patterns: Vec<&str> = prefix_rules.keys().map(|s| s.as_str()).collect();
            if let Ok(ac) = AhoCorasick::builder().build(&patterns) {
                let mut by_pattern = vec![Vec::new(); patterns.len()];
                for (id, p) in patterns.iter().enumerate() {
                    if let Some(v) = prefix_rules.get(*p) {
                        by_pattern[id] = v.clone();
                    }
                }
                self.regex_prefix = Some(RegexPrefixIndex { ac, by_pattern });
            }
        }
    }

    /// 诊断用：域名索引与例外表规模。
    pub fn index_counts(&self) -> (usize, usize, usize, usize) {
        (
            self.block.len(),
            self.allow.len(),
            self.rules.len(),
            self.net_count,
        )
    }

    pub fn match_request(
        &self,
        host: &str,
        raw_url: &str,
        dest: &str,
        referer: &str,
        method: &str,
    ) -> MatchResult {
        self.match_request_cnames(host, raw_url, dest, referer, method, &[])
    }

    pub fn match_request_cnames(
        &self,
        host: &str,
        raw_url: &str,
        dest: &str,
        referer: &str,
        method: &str,
        aliases: &[String],
    ) -> MatchResult {
        let t0 = std::time::Instant::now();
        let u = UrlInfo::new_aliases(host, raw_url, aliases);
        // 页面域未知（无 Referer）时必须保持为空，不能用请求 host 兜底：
        // 兜底会让 page_reg == host_reg 恒成立，于是 `$~3p`（第一方）在所有直连
        // 请求上成立，`/assets/jquery/api100.js?type=$~3p` 这类无 host 限定的路径
        // 规则就把 v.qq.com 自己的脚本判成“第一方广告”403，播放器缺脚本白屏。
        // 页面未知时 $domain/$3p/$~3p 一律不成立，结果仍按 page_dependent 存 exact 缓存。
        let page = page_host(referer);
        let mask = dest_mask(dest);
        // 带 query 的 URL 不能复用“页面无关”的 base key，但可以安全地复用
        // 包含完整 query 的 exact key；广告脚本/上报接口大量带 query，这一步
        // 能把此前完全绕过缓存的请求重新纳入 exact 缓存。
        let cacheable = u.path.len() <= 2048;
        let base_key = if cacheable && !u.path.contains('?') {
            Some(self.cache_key_hash(1, &u.host, &u.aliases, &u.path, dest, method, None))
        } else {
            None
        };
        let exact_key = if cacheable {
            Some(self.cache_key_hash(2, &u.host, &u.aliases, &u.path, dest, method, Some(&page)))
        } else {
            None
        };

        // 页面无关结果优先查 base key：同一资源从不同 referer 请求时也能复用。
        if let Some(key) = base_key {
            if let Some(mut out) = self.cache_lookup(key) {
                self.cache_base_hits.fetch_add(1, Ordering::Relaxed);
                self.record_match(t0.elapsed());
                out.cached = true;
                return out;
            }
        }
        if let Some(key) = exact_key {
            if let Some(mut out) = self.cache_lookup(key) {
                self.record_match(t0.elapsed());
                out.cached = true;
                return out;
            }
        }
        if cacheable {
            self.cache_misses.fetch_add(1, Ordering::Relaxed);
        }

        let mut page_dependent = false;
        let out = self.match_core(&u, &page, mask, method, &u.aliases, &mut page_dependent);
        if page_dependent {
            if let Some(key) = exact_key {
                self.cache_store(key, &out);
            }
        } else if let Some(key) = base_key {
            self.cache_store(key, &out);
        } else if let Some(key) = exact_key {
            self.cache_store(key, &out);
        }
        self.record_match(t0.elapsed());
        out
    }

    fn cache_key_hash(
        &self,
        tag: u8,
        host: &str,
        aliases: &[String],
        path: &str,
        dest: &str,
        method: &str,
        page: Option<&str>,
    ) -> u128 {
        fn part(h: &mut dyn Hasher, s: &str) {
            h.write(s.as_bytes());
            h.write_u8(0xff);
        }
        // 两种不同算法组合 128-bit：ahash 负责低 64 位，SipHash 负责高 64 位。
        // 同一算法的两个同种子实例会得到相同结果，等于只有 64 位，碰撞率翻倍。
        let mut h1 = ahash::AHasher::default();
        let mut h2 = std::collections::hash_map::DefaultHasher::new();
        for h in [&mut h1 as &mut dyn Hasher, &mut h2 as &mut dyn Hasher] {
            h.write_u8(tag);
            part(h, host);
            h.write_usize(aliases.len());
            for alias in aliases {
                part(h, alias);
            }
            part(h, path);
            part(h, dest);
            part(h, method);
            match page {
                Some(p) => {
                    h.write_u8(1);
                    part(h, p);
                }
                None => h.write_u8(0),
            }
        }
        ((h1.finish() as u128) << 64) | h2.finish() as u128
    }

    fn record_match(&self, elapsed: std::time::Duration) {
        let ns = elapsed.as_nanos() as u64;
        self.match_ops.fetch_add(1, Ordering::Relaxed);
        self.match_ns.fetch_add(ns, Ordering::Relaxed);
        let bucket = if ns == 0 {
            0
        } else {
            (63 - ns.leading_zeros() as usize).min(MATCH_BUCKETS - 1)
        };
        self.match_hist[bucket].fetch_add(1, Ordering::Relaxed);
    }

    fn cache_lookup(&self, key: u128) -> Option<MatchResult> {
        let shard = cache_shard(key);
        let t0 = std::time::Instant::now();
        if let Ok(cache) = self.cache[shard].read() {
            if let Some(v) = cache.map.get(&key) {
                let mut out = v.as_ref().clone();
                self.cache_hits.fetch_add(1, Ordering::Relaxed);
                self.cache_hit_ns
                    .fetch_add(t0.elapsed().as_nanos() as u64, Ordering::Relaxed);
                self.cache_hit_ops.fetch_add(1, Ordering::Relaxed);
                out.cached = true;
                return Some(out);
            }
        }
        None
    }

    fn cache_store(&self, key: u128, out: &MatchResult) {
        let shard = cache_shard(key);
        if let Ok(mut cache) = self.cache[shard].write() {
            if cache.map.len() >= 2048 {
                if let Some(old) = cache.keys.pop_front() {
                    cache.map.remove(&old);
                    self.cache_evictions.fetch_add(1, Ordering::Relaxed);
                }
            }
            if !cache.map.contains_key(&key) {
                cache.keys.push_back(key);
            }
            cache.map.insert(key, Arc::new(out.clone()));
        }
    }

    fn is_generic(&self, idx: usize) -> bool {
        self.generic_bits
            .get(idx / 64)
            .map(|w| w & (1u64 << (idx % 64)) != 0)
            .unwrap_or(false)
    }

    fn match_core(
        &self,
        u: &UrlInfo,
        page: &str,
        mask: u16,
        method: &str,
        aliases: &[String],
        page_dependent: &mut bool,
    ) -> MatchResult {
        CAND_BITS.with(|cell| {
            let mut bits = cell.borrow_mut();
            bits.reset(self.rules.len());
            self.match_core_inner(u, page, mask, method, aliases, page_dependent, &mut bits)
        })
    }

    fn match_core_inner(
        &self,
        u: &UrlInfo,
        page: &str,
        mask: u16,
        method: &str,
        aliases: &[String],
        page_dependent: &mut bool,
        bits: &mut CandidateBits,
    ) -> MatchResult {
        *page_dependent = false;
        let method_upper = method.to_ascii_uppercase();
        let page_reg = registrable(page);
        let mut allow_hit = false;
        let important_possible = std::iter::once(&u.host)
            .chain(aliases.iter())
            .any(|host| host_suffixes(host).any(|suf| self.important_host.contains(suf)));
        for host in std::iter::once(&u.host).chain(aliases.iter()) {
            for suf in host_suffixes(host) {
                if self.allow.contains(suf) {
                    allow_hit = true;
                    if !important_possible {
                        return MatchResult {
                            rule: "exception".into(),
                            exception: true,
                            ..Default::default()
                        };
                    }
                }
            }
        }

        for host in std::iter::once(&u.host).chain(aliases.iter()) {
            for suf in host_suffixes(host) {
                if let Some(v) = self.host_index.lookup(suf) {
                    bits.insert_slice(v);
                }
            }
        }
        #[cfg(feature = "hyperscan")]
        let mut hs_used = false;
        #[cfg(feature = "hyperscan")]
        if let Some(hs) = &self.hs_index {
            hs.scan(&u.low, |idx| bits.insert_count(idx));
            hs_used = true;
        }
        #[cfg(feature = "hyperscan")]
        if !hs_used {
            each_url_token(&u.low, |tok| {
                if let Some(v) = self.token_index.get(tok) {
                    bits.insert_slice(v);
                }
            });
            each_url_token(&u.low, |tok| {
                if let Some(v) = self.fallback_token_index.get(tok) {
                    bits.insert_slice(v);
                }
            });
        }
        #[cfg(not(feature = "hyperscan"))]
        {
            each_url_token(&u.low, |tok| {
                if let Some(v) = self.token_index.get(tok) {
                    bits.insert_slice(v);
                }
            });
            each_url_token(&u.low, |tok| {
                if let Some(v) = self.fallback_token_index.get(tok) {
                    bits.insert_slice(v);
                }
            });
        }
        if let Some(rp) = &self.regex_prefix {
            rp.candidates(&u.low, bits);
        }
        let slot = mask_slot(mask);
        let mut fb = 0usize;
        for suf in host_suffixes(page) {
            if let Some(v) = self.fallback_domain_index.get(suf) {
                fb += v.len();
                bits.insert_slice(v);
            }
            if let Some(v) = self.fallback_domain_glob_index.get(suf) {
                fb += v.len();
                bits.insert_slice(v);
            }
        }
        if let Some(li) = &self.fallback_literal_index {
            fb += li.candidates(&u.low, bits);
        }
        if let Some(slot) = slot {
            fb += self.fallback_by_mask[slot].len();
            bits.insert_slice(&self.fallback_by_mask[slot]);
        } else {
            fb += self.fallback_unindexed.len() + self.generic_unindexed.len();
            bits.insert_slice(&self.fallback_unindexed);
            bits.insert_slice(&self.generic_unindexed);
        }
        self.fallback_candidates.fetch_add(fb, Ordering::Relaxed);
        self.candidates_total.fetch_add(bits.raw, Ordering::Relaxed);
        if std::env::var_os("NETSANITIZER_PROFILE_TIMING").is_some() {
            eprintln!(
                "candidates={} fallback_eval={} fallback={} indexed_fallback={} host={}",
                bits.raw,
                fb,
                self.fallback.len(),
                self.fallback_token_index.len(),
                u.host
            );
        }

        let mut important_hit = String::new();
        let mut exception_hit = String::new();
        let mut important_exception = false;
        let mut block_hit = String::new();
        let mut mod_hit: Option<MatchResult> = slot.and_then(|s| self.generic_mods[s].clone());
        let skip_generic = mod_hit.is_some();

        bits.for_each(|idx| {
            self.rules_evaluated.fetch_add(1, Ordering::Relaxed);
            let Some(r) = self.rules.get(idx) else {
                return;
            };
            // 通用修饰符命中后可以跳过同类的通用规则，但 exception 必须继续
            // 参与，否则 `@@|http://.../page|$document` 永远压不住
            // `*$doc,removeparam=...`，导致精确白名单失效。
            if skip_generic && !r.exception && self.is_generic(idx) {
                return;
            }
            if r.third_party != 0
                || !r.domains_pos.is_empty()
                || !r.domains_neg.is_empty()
                || !r.domains_regex.is_empty()
                || !r.domains_regex_neg.is_empty()
            {
                *page_dependent = true;
            }
            if !r.matches(u, page, mask, &method_upper, &page_reg, aliases) {
                return;
            }
            if r.exception {
                if exception_hit.is_empty() || r.important {
                    exception_hit = r.src.clone();
                    important_exception = r.important;
                }
                return;
            }
            if r.important && important_hit.is_empty() {
                important_hit = r.src.clone();
            }
            if r.is_modifier() {
                let m = mod_hit.get_or_insert_with(|| MatchResult {
                    rule: r.src.clone(),
                    ..Default::default()
                });
                if m.rule.is_empty() {
                    m.rule = r.src.clone();
                }
                m.remove_params.extend(r.remove_params.iter().cloned());
                m.remove_cookies.extend(r.remove_cookies.iter().cloned());
                m.remove_headers.extend(r.remove_headers.iter().cloned());
                if m.replace.is_none() {
                    m.replace = r.replace.clone();
                }
                if m.redirect.is_empty() {
                    m.redirect = r.redirect.clone();
                }
                if m.csp.is_empty() {
                    m.csp = r.csp.clone();
                } else if !r.csp.is_empty() && !m.csp.contains(&r.csp) {
                    m.csp.push_str("; ");
                    m.csp.push_str(&r.csp);
                }
                if m.permissions.is_empty() {
                    m.permissions = r.permissions.clone();
                }
                if m.url_transform.is_none() {
                    m.url_transform = r.url_transform.clone();
                }
                m.inline_script |= r.inline_script;
                m.inline_font |= r.inline_font;
                m.strip_set_cookie |= r.strip_set_cookie;
                m.set_cookie_names
                    .extend(r.set_cookie_names.iter().cloned());
                m.webrtc |= r.webrtc;
                m.json_prune.extend(r.json_prune.iter().cloned());
                m.hls.extend(r.hls.iter().cloned());
                return;
            }
            if block_hit.is_empty() {
                block_hit = r.src.clone();
            }
        });

        if important_exception {
            return MatchResult {
                rule: "exception".into(),
                exception: true,
                ..Default::default()
            };
        }
        if !important_hit.is_empty() {
            return MatchResult {
                block: true,
                rule: important_hit,
                ..Default::default()
            };
        }
        if allow_hit {
            return MatchResult {
                rule: "exception".into(),
                exception: true,
                ..Default::default()
            };
        }
        if !exception_hit.is_empty() {
            return MatchResult {
                rule: "exception".into(),
                exception: true,
                ..Default::default()
            };
        }
        if !block_hit.is_empty() {
            return MatchResult {
                block: true,
                rule: block_hit,
                ..Default::default()
            };
        }
        for host in std::iter::once(&u.host).chain(aliases.iter()) {
            for suf in host_suffixes(host) {
                if let Some(src) = self.block.get(suf) {
                    return MatchResult {
                        block: true,
                        rule: src.clone(),
                        ..Default::default()
                    };
                }
            }
        }
        if let Some(m) = mod_hit {
            if !m.redirect.is_empty() {
                return MatchResult {
                    block: true,
                    redirect: m.redirect.clone(),
                    ..m
                };
            }
            return m;
        }
        MatchResult::default()
    }

    pub fn scriptlet_js(&self, host: &str, max: usize) -> String {
        self.cosmetic.scriptlet_js(host, max)
    }

    pub fn extended_js(&self, host: &str, max: usize) -> String {
        self.cosmetic.extended_js(host, max)
    }

    pub fn extended_count(&self) -> usize {
        self.cosmetic.extended_count()
    }

    /// 原始 cosmetic CSS 规则数（不含 scriptlet/extended）。
    pub fn css_count(&self) -> usize {
        self.cosmetic.count()
    }

    pub fn webrtc_for(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        for suf in host_suffixes(&host) {
            if self.webrtc_except.contains(suf) {
                return false;
            }
        }
        if self.webrtc_all {
            return true;
        }
        let hit = host_suffixes(&host).any(|s| self.webrtc_pages.contains(s));
        hit
    }

    pub fn css_for(&self, host: &str, max_bytes: usize) -> (Arc<String>, usize) {
        self.cosmetic.css_for(
            host,
            max_bytes,
            &self.hide_off,
            &self.gen_off,
            &self.spec_off,
        )
    }

    /// 站点专属 CSS（独立 id 注入，见 `CosmeticSet::site_css_for`）。
    pub fn site_css_for(&self, host: &str, max_bytes: usize) -> (Arc<String>, usize) {
        self.cosmetic.site_css_for(host, max_bytes, &self.spec_off)
    }

    /// DNS 前置阻断专用查询的三态结果。
    ///
    /// DNS 层没有 path / 资源类型 / 来源页语义，用完整 `match_request` 会拿
    /// `http://host/` 这个假 URL 参与匹配，带 path 的规则可能被误判，而且每次
    /// 查询都要走候选集 + 正则 + 缓存，开销远高于纯域名表。这里与 Go 的
    /// `Set.DNSBlock` / `Set.DNSAllow` 同口径：只查纯域名表（host-only 规则），
    /// 例外（allow）优先于阻断，宁可少拦不误杀。
    ///
    /// 纯域名三态判定：允许 > 阻断 > 无规则。
    ///
    /// `host_suffixes` 从最具体到最宽泛，第一层命中的阻断即最深匹配（与 Go
    /// `dnsIndex.walk` 的“取最深命中”一致）；而任何一层 allow 都直接短路，
    /// 让 `@@` 例外能压过更深层的阻断。
    pub fn dns_verdict(&self, host: &str) -> DnsVerdict {
        let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if h.is_empty() {
            return DnsVerdict::None;
        }
        let mut hit: Option<&String> = None;
        for suf in host_suffixes(&h) {
            if self.allow.contains(suf) {
                return DnsVerdict::Allow;
            }
            if hit.is_none() {
                if let Some(src) = self.block.get(suf) {
                    hit = Some(src);
                }
            }
        }
        match hit {
            Some(src) => DnsVerdict::Block(src.clone()),
            None => DnsVerdict::None,
        }
    }

    /// 是否被 `@@` 例外显式放行（DNS-only 表查表前的短路条件）。
    pub fn dns_allow(&self, host: &str) -> bool {
        matches!(self.dns_verdict(host), DnsVerdict::Allow)
    }

    /// 纯域名阻断查询，命中返回规则来源行。
    pub fn dns_block(&self, host: &str) -> Option<String> {
        match self.dns_verdict(host) {
            DnsVerdict::Block(src) => Some(src),
            _ => None,
        }
    }

    pub fn block_count(&self) -> usize {
        self.block.len()
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// 真实网络规则数（与 Go 的 CountNet 同口径）：不含 disabled 占位，
    /// 也不含走纯域名表（block/allow）的 host-only 规则。
    pub fn net_count(&self) -> usize {
        self.net_count
    }

    /// 导出计入 net_count 的结构化网络规则原始行（去重后），用于与 Go 对拍。
    pub fn dump_net_rules(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .rules
            .iter()
            .filter(|r| !r.disabled)
            .map(|r| r.src.clone())
            .collect();
        out.sort();
        out
    }

    /// 导出纯域名阻断表原始行，与 Go 的 DumpBlockRules 对拍。
    pub fn dump_block_rules(&self) -> Vec<String> {
        let mut out: Vec<String> = self.block.values().cloned().collect();
        out.sort();
        out
    }

    pub fn rejected_count(&self) -> usize {
        self.rejected
    }

    pub fn rejected_samples(&self) -> &[String] {
        &self.rejected_samples
    }

    pub fn match_stats(&self) -> (usize, usize, usize, usize) {
        let cache = self
            .cache
            .iter()
            .filter_map(|s| s.read().ok().map(|c| c.map.len()))
            .sum();
        (
            self.cache_hits.load(Ordering::Relaxed),
            self.cache_misses.load(Ordering::Relaxed),
            self.fallback_candidates.load(Ordering::Relaxed),
            cache,
        )
    }

    /// 命中路径从加锁到克隆出结果的平均耗时（微秒）。用于识别锁竞争：
    /// 4 核路由器正常情况下应远低于 50us；持续偏高说明缓存分片或锁需要调整。
    pub fn cache_hit_avg_us(&self) -> u64 {
        let ns = self.cache_hit_ns.load(Ordering::Relaxed);
        let ops = self.cache_hit_ops.load(Ordering::Relaxed);
        if ops == 0 {
            0
        } else {
            ns / ops / 1000
        }
    }

    /// 页面无关 base key 的命中数，用于确认跨 referer 复用是否真的生效。
    pub fn cache_base_hits(&self) -> usize {
        self.cache_base_hits.load(Ordering::Relaxed)
    }

    fn match_percentile(&self, p: u64) -> u64 {
        let total: u64 = self
            .match_hist
            .iter()
            .map(|b| b.load(Ordering::Relaxed))
            .sum();
        if total == 0 {
            return 0;
        }
        let target = (total.saturating_mul(p).saturating_add(99)) / 100;
        let mut seen = 0u64;
        for (i, bucket) in self.match_hist.iter().enumerate() {
            seen += bucket.load(Ordering::Relaxed);
            if seen >= target {
                // 指数桶的上界；24 个桶覆盖到 16ms，超出按 16ms 计。
                return 1u64 << (i + 1).min(63);
            }
        }
        1u64 << MATCH_BUCKETS
    }

    pub fn match_metrics(&self) -> MatchMetrics {
        let ops = self.match_ops.load(Ordering::Relaxed);
        let ns = self.match_ns.load(Ordering::Relaxed);
        let hit_ns = self.cache_hit_ns.load(Ordering::Relaxed);
        let hit_ops = self.cache_hit_ops.load(Ordering::Relaxed);
        MatchMetrics {
            cache_base_hits: self.cache_base_hits.load(Ordering::Relaxed),
            cache_evictions: self.cache_evictions.load(Ordering::Relaxed),
            cache_hit_avg_ns: if hit_ops == 0 { 0 } else { hit_ns / hit_ops },
            match_ops: ops,
            match_avg_ns: if ops == 0 { 0 } else { ns / ops },
            match_p50_ns: self.match_percentile(50),
            match_p95_ns: self.match_percentile(95),
            match_p99_ns: self.match_percentile(99),
            candidates_total: self.candidates_total.load(Ordering::Relaxed),
            rules_evaluated: self.rules_evaluated.load(Ordering::Relaxed),
            fallback_unindexed: self.fallback_unindexed.len(),
        }
    }
}

fn parse_cosmetic_control(line: &str) -> Option<(String, String)> {
    let i = line.find('$')?;
    if i == 0 {
        return None;
    }
    let opts = line[i + 1..].to_ascii_lowercase();
    let kind = ["elemhide", "generichide", "specifichide"]
        .iter()
        .find(|k| opts.contains(**k))?
        .to_string();
    let mut body = &line[..i];
    body = body.strip_prefix("@@").unwrap_or(body);
    body = body.strip_prefix("||").unwrap_or(body);
    body = body.strip_suffix('^').unwrap_or(body);
    body = body.trim_matches('/');
    if let Some(j) = body.find(['^', '/']) {
        body = &body[..j];
    }
    let host = body.trim_matches('.').to_ascii_lowercase();
    if !is_domain(&host) {
        return None;
    }
    Some((host, kind))
}

fn badfilter_key(line: &str) -> Option<String> {
    let i = line.rfind('$')?;
    if i == 0 {
        return None;
    }
    let opts = &line[i + 1..];
    if !opts.to_ascii_lowercase().contains("badfilter") {
        return None;
    }
    let mut kept = Vec::new();
    for raw in opts.split(',') {
        let t = raw.trim().trim_start_matches('~').to_ascii_lowercase();
        if t.is_empty() || t == "badfilter" {
            continue;
        }
        kept.push(t);
    }
    let mut key = line[..i].strip_prefix("@@").unwrap_or(&line[..i]).to_string();
    if !kept.is_empty() {
        key.push('$');
        key.push_str(&kept.join(","));
    }
    Some(key)
}

fn norm_rule_key(src: &str) -> String {
    let mut s = src.trim().to_string();
    s = s.strip_prefix("@@").unwrap_or(&s).to_string();
    if let Some(i) = s.rfind('$') {
        if i > 0 {
            let opts: Vec<String> = s[i + 1..]
                .split(',')
                .map(|o| o.trim().to_ascii_lowercase())
                .filter(|o| !o.is_empty() && o != "badfilter" && o != "~badfilter")
                .collect();
            s.truncate(i);
            if !opts.is_empty() {
                s.push('$');
                s.push_str(&opts.join(","));
            }
        }
    }
    s.strip_prefix("@@").unwrap_or(&s).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// DNS 前置阻断只认纯域名表：host-only 阻断命中，@@ 例外优先，
    /// 带 path 的网络规则不应在 DNS 层命中（DNS 没有 path 语义）。
    #[test]
    fn dns_verdict_three_states() {
        let mut s = RuleSet::new();
        s.add_line("||tracker.example.com^");
        s.add_line("||ads.example.net^$script");
        s.finalize();

        assert!(matches!(
            s.dns_verdict("tracker.example.com"),
            DnsVerdict::Block(_)
        ));
        // 后缀回退：子域也命中父域规则
        assert!(s.dns_block("a.b.tracker.example.com").is_some());
        // 带类型修饰符的规则不进纯域名表，DNS 层不拦（与 Go 同口径）
        assert_eq!(s.dns_verdict("ads.example.net"), DnsVerdict::None);
        assert_eq!(s.dns_verdict("unrelated.example.org"), DnsVerdict::None);
    }

    #[test]
    fn dns_verdict_allow_wins_over_deeper_block() {
        let mut s = RuleSet::new();
        s.add_line("||example.com^");
        s.add_line("@@||shop.example.com^");
        s.finalize();

        assert!(matches!(
            s.dns_verdict("shop.example.com"),
            DnsVerdict::Allow
        ));
        // 同级其它子域仍被阻断
        assert!(s.dns_block("mail.example.com").is_some());
        // 大小写与末尾点都要归一
        assert!(matches!(
            s.dns_verdict("SHOP.Example.COM."),
            DnsVerdict::Allow
        ));
    }

    #[test]
    fn domain_glob_anchor_uses_safe_suffix() {
        assert_eq!(
            domain_glob_anchor("ads*.example.com"),
            Some("example.com".to_string())
        );
        assert_eq!(
            domain_glob_anchor("*.sub.example.com"),
            Some("sub.example.com".to_string())
        );
        assert_eq!(domain_glob_anchor("ads*"), None);
        assert_eq!(domain_glob_anchor("example.*"), None);
        assert_eq!(domain_glob_anchor("ads*.example.*"), None);
    }

    #[test]
    fn removeparam_cookie_wildcard_and_regex_split() {
        let mut s = RuleSet::new();
        s.add_line("||t.example^$removeparam");
        s.add_line("||t.example^$cookie");
        s.add_line("||t.example^$removeparam=/^(utm_|ref)$/");
        s.finalize();
        let r = s.match_request("t.example", "https://t.example/a?x=1", "script", "", "GET");
        assert_eq!(
            r.remove_params,
            vec!["*".to_string(), "/^(utm_|ref)$/".to_string()]
        );
        assert_eq!(r.remove_cookies, vec!["*".to_string()]);
        let mut s2 = RuleSet::new();
        s2.add_line("||r.example^$removeparam=/^(utm_|ref)$/");
        s2.finalize();
        let r2 = s2.match_request("r.example", "https://r.example/a", "script", "", "GET");
        assert_eq!(r2.remove_params, vec!["/^(utm_|ref)$/".to_string()]);
    }

    #[test]
    fn option_only_rules_are_not_misparsed_as_urls() {
        let mut s = RuleSet::new();
        s.add_line("$csp=script-src 'self' 'unsafe-inline',domain=kino.example");
        s.add_line("$popup,third-party,domain=mixdrop.*");
        s.finalize();
        assert_eq!(s.rules.len(), 2);
        // `$csp=…,domain=` 是能落地的动作规则（与 Go 同口径），必须真正生效；
        // `$popup` 只是类型修饰，保留 disabled 占位。
        assert!(!s.rules[0].disabled);
        assert_eq!(s.rules[0].csp, "script-src 'self' 'unsafe-inline'");
        assert!(s.rules[1].disabled);
        assert_eq!(s.fallback_unindexed.len(), 0);
    }

    #[test]
    fn webrtc_domain_rules_are_active() {
        let mut s = RuleSet::new();
        s.add_line("$webrtc,domain=ack.example|allthetests.example");
        s.finalize();
        assert_eq!(s.rules.len(), 1);
        assert!(!s.rules[0].disabled);
        assert!(s.webrtc_for("ack.example"));
        assert!(s.webrtc_for("sub.allthetests.example"));
        assert!(!s.webrtc_for("other.example"));
        // `$…,badfilter` 是撤销动作，绝不能自己变成生效规则。
        let mut b = RuleSet::new();
        b.add_line("$csp=script-src 'none',domain=csp.example,badfilter");
        b.finalize();
        assert_eq!(b.rules.len(), 1);
        assert!(b.rules[0].disabled);
    }

    #[test]
    fn generic_modifiers_do_not_enter_candidate_bitmap() {
        let mut s = RuleSet::new();
        s.add_line("*$removeparam=utm_source");
        s.add_line("*$removeparam=fbclid");
        s.finalize();
        // 通用修饰符已预合并进 generic_mods；只剩无法按 mask 落桶的规则才进兜底。
        assert_eq!(s.fallback_unindexed.len(), 0);
        assert_eq!(s.generic_unindexed.len(), 2);
        let r = s.match_request(
            "clean.example",
            "https://clean.example/a?utm_source=x&fbclid=y&keep=1",
            "document",
            "",
            "GET",
        );
        assert_eq!(
            r.remove_params,
            vec!["utm_source".to_string(), "fbclid".to_string()]
        );
        let mut unknown =
            s.match_request("clean.example", "https://clean.example/a", "", "", "GET");
        assert_eq!(
            unknown.remove_params,
            vec!["utm_source".to_string(), "fbclid".to_string()]
        );
    }

    #[test]
    fn cname_alias_matches_host_anchor() {
        let mut s = RuleSet::new();
        s.add_line("||ads.tracker.net^");
        s.add_line("||cdn.bad.example^$script");
        s.finalize();
        let r = s.match_request_cnames(
            "www.clean.com",
            "https://www.clean.com/a.js",
            "script",
            "",
            "GET",
            &["edge.clean.com".to_string(), "ads.tracker.net".to_string()],
        );
        assert!(r.block, "block table alias should hit: {r:?}");
        let r2 = s.match_request_cnames(
            "www.clean.com",
            "https://www.clean.com/a.js",
            "script",
            "",
            "GET",
            &["cdn.bad.example".to_string()],
        );
        assert!(r2.block, "host anchored alias should hit: {r2:?}");
        let r3 = s.match_request(
            "www.clean.com",
            "https://www.clean.com/a.js",
            "script",
            "",
            "GET",
        );
        assert!(!r3.block, "alias must not leak: {r3:?}");
    }

    #[test]
    fn app_scoped_rules_do_not_become_global() {
        let mut s = RuleSet::new();
        s.add_line("@@*$app=com.cinemark.mobile");
        s.add_line("|http$app=com.rock.gota|com.hll.fileexplorer");
        s.add_line("||dig.bdurl.net^");
        s.finalize();

        let ex = s.match_request("example.com", "https://example.com/", "", "", "GET");
        assert!(
            !ex.block && !ex.exception,
            "app exception leaked globally: {ex:?}"
        );

        let dig = s.match_request("dig.bdurl.net", "https://dig.bdurl.net/", "", "", "GET");
        assert!(
            dig.block,
            "normal block rule lost after app-rule fix: {dig:?}"
        );
        assert_eq!(dig.rule, "||dig.bdurl.net^");
    }

    #[test]
    fn duplicate_lines_are_deduped() {
        let mut s = RuleSet::new();
        s.add_line("||dup.example^$script");
        let before = s.net_count;
        s.add_line("||dup.example^$script");
        assert_eq!(s.net_count, before, "duplicate rule must be skipped");
    }

    #[test]
    fn fallback_regex_requires_literal_and_keeps_optional_cases() {
        let mut s = RuleSet::new();
        // 没有前缀，但 adserver 是每个匹配都必然包含的字面量，应进入二级索引。
        s.add_line(r"/.*adserver.*/");
        // 分支里的字面量不是全局必需，不能进索引，只能留在兜底桶。
        s.add_line(r"/(?:adzone|sponsorbox)/");
        s.finalize();

        assert!(s.fallback_token_index.contains_key("adserver"));
        assert!(!s.fallback_token_index.contains_key("adzone"));

        let hit = s.match_request(
            "cdn.example.com",
            "https://cdn.example.com/x/adserver/video.js",
            "script",
            "https://news.example.com/",
            "GET",
        );
        assert!(
            hit.block,
            "indexed fallback regex must still match: {hit:?}"
        );

        let hit = s.match_request(
            "cdn.example.com",
            "https://cdn.example.com/x/adzone/video.js",
            "script",
            "https://news.example.com/",
            "GET",
        );
        assert!(hit.block, "alternation fallback must not be lost: {hit:?}");

        let hit = s.match_request(
            "cdn.example.com",
            "https://cdn.example.com/x/no-ad-here.js",
            "script",
            "https://news.example.com/",
            "GET",
        );
        assert!(!hit.block, "unrelated URL must not match: {hit:?}");
    }

    #[test]
    fn fallback_domain_glob_rules_are_page_indexed() {
        let mut s = RuleSet::new();
        s.add_line("*$script,domain=*.tracker.example");
        s.add_line("*$script,domain=ads*.media.example");
        s.finalize();

        assert!(s.fallback_domain_glob_index.contains_key("tracker.example"));
        assert!(s.fallback_domain_glob_index.contains_key("media.example"));

        let hit = s.match_request(
            "cdn.example.com",
            "https://cdn.example.com/v.js",
            "script",
            "https://sub.tracker.example/watch/1",
            "GET",
        );
        assert!(hit.block, "glob domain fallback must match: {hit:?}");

        let miss = s.match_request(
            "cdn.example.com",
            "https://cdn.example.com/v.js",
            "script",
            "https://other.example/",
            "GET",
        );
        assert!(!miss.block, "unrelated referer must not match: {miss:?}");
    }

    #[test]
    fn fallback_domain_rules_are_page_indexed() {
        let mut s = RuleSet::new();
        s.add_line("*$script,domain=dybee.tv");
        s.add_line("*$script,third-party,domain=mixdrop.*");
        s.finalize();

        assert!(s.fallback_domain_index.contains_key("dybee.tv"));
        assert!(
            !s.fallback_domain_index.contains_key("mixdrop.*"),
            "wildcard domain must stay in unindexed fallback"
        );

        let hit = s.match_request(
            "cdn.example.com",
            "https://cdn.example.com/video.js",
            "script",
            "https://dybee.tv/watch/1",
            "GET",
        );
        assert!(
            hit.block,
            "domain-indexed fallback must still match: {hit:?}"
        );

        let miss = s.match_request(
            "cdn.example.com",
            "https://cdn.example.com/video.js",
            "script",
            "https://other.example.org/",
            "GET",
        );
        assert!(
            !miss.block,
            "domain-indexed fallback must not leak to other pages: {miss:?}"
        );
    }

    #[test]
    fn fallback_short_literals_use_ac_index() {
        let mut s = RuleSet::new();
        s.add_line("-468-60-");
        s.add_line("-ad.jpg?");
        s.finalize();

        let li = s.fallback_literal_index.as_ref().expect("literal index");
        assert_eq!(li.by_pattern.len(), 2);

        let hit = s.match_request(
            "cdn.example.com",
            "https://cdn.example.com/banner-468-60-b.jpg",
            "image",
            "https://news.example.com/",
            "GET",
        );
        assert!(hit.block, "literal AC fallback must match: {hit:?}");

        let miss = s.match_request(
            "cdn.example.com",
            "https://cdn.example.com/banner-large.jpg",
            "image",
            "https://news.example.com/",
            "GET",
        );
        assert!(
            !miss.block,
            "literal AC fallback must not overmatch: {miss:?}"
        );
    }

    #[test]
    fn page_independent_cache_reuses_across_referers() {
        let mut s = RuleSet::new();
        s.add_line("||cdn.example.com^");
        s.finalize();

        let first = s.match_request(
            "cdn.example.com",
            "https://cdn.example.com/ad.js",
            "script",
            "https://site-a.example/",
            "GET",
        );
        assert!(first.block);
        assert!(!first.cached);

        let second = s.match_request(
            "cdn.example.com",
            "https://cdn.example.com/ad.js",
            "script",
            "https://site-b.example/",
            "GET",
        );
        assert!(second.block);
        assert!(
            second.cached,
            "page-independent result should hit base cache"
        );
        assert!(s.cache_base_hits() >= 1);
    }

    #[test]
    fn page_dependent_rules_do_not_enter_base_cache() {
        let mut s = RuleSet::new();
        s.add_line("||ads.example.com^$domain=site-a.example");
        s.finalize();

        let a = s.match_request(
            "ads.example.com",
            "https://ads.example.com/ad.js",
            "script",
            "https://site-a.example/",
            "GET",
        );
        assert!(a.block);
        let b = s.match_request(
            "ads.example.com",
            "https://ads.example.com/ad.js",
            "script",
            "https://site-b.example/",
            "GET",
        );
        assert!(!b.block, "domain scoped rule must not leak to another page");
        assert_eq!(
            s.cache_base_hits(),
            0,
            "page-dependent result cannot use base key"
        );
    }

    #[test]
    fn third_party_rules_do_not_enter_base_cache() {
        let mut s = RuleSet::new();
        s.add_line("||ads.thirdparty.test^$third-party");
        s.finalize();

        let same = s.match_request(
            "ads.thirdparty.test",
            "https://ads.thirdparty.test/ad.js",
            "script",
            "https://thirdparty.test/page",
            "GET",
        );
        assert!(!same.block, "same-site request is not third-party");
        let other = s.match_request(
            "ads.thirdparty.test",
            "https://ads.thirdparty.test/ad.js",
            "script",
            "https://news.example.org/",
            "GET",
        );
        assert!(other.block, "cross-site request is third-party");
        assert_eq!(
            s.cache_base_hits(),
            0,
            "third-party result cannot use base key"
        );
    }
}

#[test]
fn regex_dollar_anchor_with_options_matches() {
    let mut s = RuleSet::new();
    s.add_line(r"/\.js$/$script");
    s.add_line(r"/clean$/");
    s.finalize();
    let r = s.match_request(
        "example.com",
        "https://example.com/a.js",
        "script",
        "https://example.com/",
        "GET",
    );
    assert!(r.block, "regex dollar anchor should match: {r:?}");
}

#[test]
fn replace_value_dollar_not_split() {
    let mut s = RuleSet::new();
    s.add_line(r"||r.example^$replace=/a$/b/");
    s.finalize();
    let r = s.match_request("r.example", "https://r.example/a", "script", "", "GET");
    let rp = r.replace.expect("replace should parse");
    assert_eq!(rp.src, "a$");
}
