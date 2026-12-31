//! 只在 DNS 层生效的域名拦截表（spyware / 反追踪类订阅）。
//!
//! 与 Go `internal/dnsblock` 同口径：
//! - 目录下的 `*.txt` / `*.list` 才会加载，其它扩展名忽略；
//! - 支持 hosts 行（`0.0.0.0 a.b`、`127.0.0.1 a.b`、`:: a.b`）与 ABP 域名锚定
//!   行（`||a.b^`）；带通配、路径、修饰符的行在 DNS 层没有意义，直接跳过；
//! - `@@` 例外只对精确 host 生效（一条 `@@` 不该放开整个域）；
//! - 匹配按后缀逐级回退，命中父域也算命中（与 HTTP 侧域名表一致）。
//!
//! 这批表动辄几十万条，只应该进入 DNS 前置阻断，不要塞进 HTTP 规则集：
//! 它们在 HTTP 层没有可判定的 path/类型语义，加进去只会白占常驻内存。

use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

/// 一份不可变快照。
#[derive(Default)]
pub struct DnsOnlySet {
    block: HashMap<String, String>,
    allow: HashSet<String>,
}

impl DnsOnlySet {
    /// 加载目录下所有列表文件；目录不存在时返回空集合（而不是报错），
    /// 这样没启用该功能的设备也能正常启动。
    pub fn load_dir(dir: &str) -> Self {
        let mut set = Self::default();
        let Ok(rd) = std::fs::read_dir(dir) else {
            return set;
        };
        let mut files: Vec<PathBuf> = rd
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.is_file() && is_list_file(p) && !is_hidden(p))
            .collect();
        files.sort();
        for p in files {
            let src = p
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default();
            if let Ok(text) = std::fs::read_to_string(&p) {
                set.parse_into(&text, &src);
            }
        }
        set
    }

    fn parse_into(&mut self, text: &str, src: &str) {
        for raw in text.lines() {
            let line = raw.trim_start_matches('\u{feff}').trim();
            if line.is_empty()
                || line.starts_with('#')
                || line.starts_with('!')
                || line.starts_with('[')
            {
                continue;
            }
            // 元素隐藏 / 脚本注入 / 带路径的规则在 DNS 层没有意义。
            if line.contains("##") || line.contains("#@#") || line.contains("#?#") {
                continue;
            }
            let (allow, body) = match line.strip_prefix("@@") {
                Some(rest) => (true, rest.trim()),
                None => (false, line),
            };
            let Some(host) = domain_of(body) else {
                continue;
            };
            if allow {
                self.allow.insert(host);
            } else {
                self.block.entry(host).or_insert_with(|| src.to_string());
            }
        }
    }

    pub fn count(&self) -> usize {
        self.block.len()
    }

    pub fn allow_count(&self) -> usize {
        self.allow.len()
    }

    /// 后缀逐级回退匹配；`@@` 例外只在精确 host 生效。
    pub fn match_host(&self, host: &str) -> Option<&str> {
        let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if h.is_empty() || self.allow.contains(&h) {
            return None;
        }
        for suf in crate::network::host_suffixes(&h) {
            if let Some(src) = self.block.get(suf) {
                return Some(src.as_str());
            }
        }
        None
    }
}

/// 目录指纹管理，支持订阅更新后热重载（不用重启边缘）。
pub struct Manager {
    dir: String,
    cur: RwLock<Arc<DnsOnlySet>>,
    sig: RwLock<u64>,
}

impl Manager {
    pub fn new(dir: &str) -> Self {
        let set = Arc::new(DnsOnlySet::load_dir(dir));
        Self {
            dir: dir.to_string(),
            cur: RwLock::new(set),
            sig: RwLock::new(sig_of(dir)),
        }
    }

    pub fn count(&self) -> usize {
        match self.cur.read() {
            Ok(s) => s.count(),
            Err(e) => e.into_inner().count(),
        }
    }

    pub fn allow_count(&self) -> usize {
        match self.cur.read() {
            Ok(s) => s.allow_count(),
            Err(e) => e.into_inner().allow_count(),
        }
    }

    pub fn match_host(&self, host: &str) -> Option<String> {
        let cur = match self.cur.read() {
            Ok(g) => g.clone(),
            Err(e) => e.into_inner().clone(),
        };
        cur.match_host(host).map(|s| s.to_string())
    }

    /// 目录指纹（文件名 + 大小 + mtime 纳秒）变化时重建快照。
    /// 只比大小会漏掉“内容改了、总字节数恰好没变”的场景，必须带 mtime。
    pub fn reload_if_changed(&self) -> bool {
        let sig = sig_of(&self.dir);
        {
            let cur = match self.sig.read() {
                Ok(g) => *g,
                Err(e) => *e.into_inner(),
            };
            if cur == sig {
                return false;
            }
        }
        let set = Arc::new(DnsOnlySet::load_dir(&self.dir));
        if let Ok(mut w) = self.cur.write() {
            *w = set;
        }
        if let Ok(mut w) = self.sig.write() {
            *w = sig;
        }
        true
    }
}

fn is_list_file(p: &Path) -> bool {
    matches!(
        p.extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .as_deref(),
        Some("txt") | Some("list")
    )
}

fn is_hidden(p: &Path) -> bool {
    p.file_name()
        .map(|n| n.to_string_lossy().starts_with('.'))
        .unwrap_or(true)
}

fn sig_of(dir: &str) -> u64 {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut items: Vec<(String, u64, u128)> = rd
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_file() && is_list_file(&e.path()))
        .filter_map(|e| {
            let md = e.metadata().ok()?;
            let mtime = md
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            Some((e.file_name().to_string_lossy().to_string(), md.len(), mtime))
        })
        .collect();
    items.sort();
    let mut h = std::collections::hash_map::DefaultHasher::new();
    for it in items {
        it.hash(&mut h);
    }
    h.finish()
}

/// 从 hosts 行或 ABP 域名锚定行里取出纯域名；其它形态一律丢弃。
fn domain_of(line: &str) -> Option<String> {
    let mut s = line;
    // hosts 格式：`0.0.0.0 domain` / `127.0.0.1 domain` / `:: domain`
    let mut parts = s.split_whitespace();
    if let Some(first) = parts.next() {
        if matches!(first, "0.0.0.0" | "127.0.0.1" | "::") {
            s = parts.next().unwrap_or("");
        }
    }
    let s = s.trim();
    let s = s.strip_prefix("||").unwrap_or(s);
    let s = s.strip_suffix('^').unwrap_or(s);
    if s.is_empty() || s.chars().any(|c| matches!(c, '*' | '/' | '$' | '?' | '=' | '\\' | ' ' | '|')) {
        return None;
    }
    let host = s.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || !host.contains('.') || host.contains(':') {
        return None;
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-' || b == b'_')
    {
        return None;
    }
    Some(host)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set_from(text: &str) -> DnsOnlySet {
        let mut s = DnsOnlySet::default();
        s.parse_into(text, "test.txt");
        s
    }

    #[test]
    fn hosts_line_is_domain() {
        let s = set_from("0.0.0.0 tracker.example.com\n");
        assert_eq!(s.match_host("tracker.example.com"), Some("test.txt"));
        // 后缀回退：子域也算命中
        assert_eq!(s.match_host("a.b.tracker.example.com"), Some("test.txt"));
        assert_eq!(s.count(), 1);
    }

    #[test]
    fn abp_anchor_and_allow() {
        let s = set_from("||metrics.example.net^\n@@metrics.example.net\n");
        assert_eq!(s.match_host("metrics.example.net"), None, "精确 @@ 例外生效");
        // 例外只对精确 host 生效，子域仍拦
        assert!(s.match_host("sub.metrics.example.net").is_some());
    }

    #[test]
    fn skips_path_and_wildcard() {
        let s = set_from("||a.example.com/path\n||*.b.example.com^\n##.ad\n");
        assert_eq!(s.count(), 0);
    }

    #[test]
    fn first_source_wins() {
        let mut s = DnsOnlySet::default();
        s.parse_into("0.0.0.0 dup.example.com\n", "a.txt");
        s.parse_into("0.0.0.0 dup.example.com\n", "b.txt");
        assert_eq!(s.match_host("dup.example.com"), Some("a.txt"));
    }

    #[test]
    fn missing_dir_is_empty_not_error() {
        let s = DnsOnlySet::load_dir("/nonexistent/definitely/not/here");
        assert_eq!(s.count(), 0);
    }
}
