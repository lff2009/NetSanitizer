//! YARA-X 内容检测侧车。
//!
//! 只接受已经由 Go 边缘缓冲好的有界响应体；每次扫描都在本进程内完成，
//! 超时/队列/规则错误都 fail-open，不把检测失败变成网页失败。
//!
//! v2：规则热重载、真实规则条数统计、按 scope 的 MIME/扩展名阻断门控。
//! v3：Office/APK 归档解包扫描；只解压关键条目，按条目类型做 scope 门控。

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Cursor, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::json;
use yara_x::{Compiler, MetaValue, Rules, Scanner};

#[derive(Debug, Deserialize)]
struct ScanRequest {
    id: u64,
    #[serde(default)]
    host: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    mime: String,
    #[serde(default)]
    body_b64: String,
    #[serde(default)]
    partial: bool,
}

#[derive(Debug, Serialize)]
struct ScanResponse {
    id: u64,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    hit: bool,
    scope_denied: bool,
    kinds: u16,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    rules: Vec<RuleHit>,
    action: String,
    severity: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    rule: Option<String>,
    elapsed_ms: u64,
    timeout: bool,
    skipped: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

#[derive(Debug, Serialize, Clone)]
struct RuleHit {
    rule: String,
    namespace: String,
    action: String,
    severity: String,
    tags: Vec<String>,
    meta: BTreeMap<String, String>,
    // 命中来自哪个内容类型：正文、Office 条目或 APK 条目；只用于 scope 门控，不输出。
    #[serde(skip)]
    entry_kinds: u16,
}

struct Counters {
    scans: AtomicU64,
    hits: AtomicU64,
    blocked: AtomicU64,
    timeouts: AtomicU64,
    skipped: AtomicU64,
    errors: AtomicU64,
    last_ms: AtomicU64,
    rule_count: AtomicU64,
    rule_files: AtomicU64,
    compile_errors: AtomicU64,
    scope_denied: AtomicU64,
    reloads: AtomicU64,
    reload_errors: AtomicU64,
    archive_scans: AtomicU64,
    archive_entries: AtomicU64,
    archive_skipped: AtomicU64,
    panics: AtomicU64,
}

impl Counters {
    fn new() -> Self {
        Self {
            scans: AtomicU64::new(0),
            hits: AtomicU64::new(0),
            blocked: AtomicU64::new(0),
            timeouts: AtomicU64::new(0),
            skipped: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            last_ms: AtomicU64::new(0),
            rule_count: AtomicU64::new(0),
            rule_files: AtomicU64::new(0),
            compile_errors: AtomicU64::new(0),
            scope_denied: AtomicU64::new(0),
            reloads: AtomicU64::new(0),
            reload_errors: AtomicU64::new(0),
            archive_scans: AtomicU64::new(0),
            archive_entries: AtomicU64::new(0),
            archive_skipped: AtomicU64::new(0),
            panics: AtomicU64::new(0),
        }
    }
}

#[derive(Clone)]
struct Ctx {
    rules: Arc<ArcSwap<Rules>>,
    rules_dir: PathBuf,
    rules_sig: Arc<Mutex<(u64, usize, u64)>>,
    mode: String,
    max_bytes: usize,
    timeout: Duration,
    status_path: PathBuf,
    log_path: PathBuf,
    counters: Arc<Counters>,
    last: Arc<Mutex<String>>,
    rule_hits: Arc<Mutex<BTreeMap<String, u64>>>,
}

struct CompileOutcome {
    rules: Rules,
    files: u64,
    rule_count: u64,
    errors: u64,
    messages: Vec<String>,
}

fn opt(args: &[String], key: &str, def: &str) -> String {
    args.iter()
        .position(|a| a == key)
        .and_then(|i| args.get(i + 1).cloned())
        .unwrap_or_else(|| def.to_string())
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn log(ctx: &Ctx, msg: &str) {
    if let Some(dir) = ctx.log_path.parent() {
        let _ = fs::create_dir_all(dir);
    }
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&ctx.log_path)
    {
        let _ = writeln!(f, "{} [yara] {}", now_ms(), msg);
    }
}

fn collect_rules(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if p.is_dir() {
            collect_rules(&p, out);
        } else if p
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| s == "yar" || s == "yara")
            .unwrap_or(false)
        {
            out.push(p);
        }
    }
}

fn meta_string(meta: &BTreeMap<String, String>, key: &str, def: &str) -> String {
    meta.get(key).cloned().unwrap_or_else(|| def.to_string())
}

fn rules_signature(dir: &Path) -> (u64, usize, u64) {
    let mut files = Vec::new();
    collect_rules(dir, &mut files);
    let mut max_mtime = 0u64;
    let mut total_bytes = 0u64;
    for p in &files {
        if let Ok(md) = fs::metadata(p) {
            total_bytes = total_bytes.saturating_add(md.len());
            if let Ok(t) = md.modified() {
                if let Ok(d) = t.duration_since(UNIX_EPOCH) {
                    let ns = d.as_nanos().min(u64::MAX as u128) as u64;
                    if ns > max_mtime {
                        max_mtime = ns;
                    }
                }
            }
        }
    }
    (max_mtime, files.len(), total_bytes)
}

fn compile_rules(dir: &Path) -> CompileOutcome {
    let mut files = Vec::new();
    collect_rules(dir, &mut files);
    files.sort();
    let mut compiler = Compiler::new();
    let mut errors = 0u64;
    let mut messages = Vec::new();
    for p in &files {
        match fs::read_to_string(p) {
            Ok(src) => {
                if let Err(e) = compiler.add_source(src.as_str()) {
                    errors += 1;
                    messages.push(format!("compile skipped {}: {e}", p.display()));
                }
            }
            Err(e) => {
                errors += 1;
                messages.push(format!("read skipped {}: {e}", p.display()));
            }
        }
    }
    let rules = compiler.build();
    let rule_count = rules.iter().count() as u64;
    CompileOutcome {
        rules,
        files: files.len() as u64,
        rule_count,
        errors,
        messages,
    }
}

fn compile_file(path: &Path) -> Result<(Rules, u64), String> {
    let src = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let mut compiler = Compiler::new();
    compiler
        .add_source(src.as_str())
        .map_err(|e| format!("compile: {e}"))?;
    let rules = compiler.build();
    let count = rules.iter().count() as u64;
    Ok((rules, count))
}

fn install_rules(ctx: &Ctx, out: CompileOutcome, initial: bool) -> bool {
    for m in &out.messages {
        log(ctx, m);
    }

    if !initial && out.errors > 0 {
        ctx.counters
            .compile_errors
            .store(out.errors, Ordering::Relaxed);
        ctx.counters.reload_errors.fetch_add(1, Ordering::Relaxed);
        log(
            ctx,
            &format!(
                "reload rejected: files={} rule_count={} errors={} (keeping previous rules)",
                out.files, out.rule_count, out.errors
            ),
        );
        return false;
    }

    let files = out.files;
    let rule_count = out.rule_count;
    let errors = out.errors;
    // 规则删除/改名后，旧规则的累计命中不应继续出现在状态里。
    let names: BTreeSet<String> = out.rules.iter().map(|r| r.identifier().to_string()).collect();
    if let Ok(mut hits) = ctx.rule_hits.lock() {
        hits.retain(|name, _| names.contains(name));
    }
    ctx.counters.rule_files.store(files, Ordering::Relaxed);
    ctx.counters.rule_count.store(rule_count, Ordering::Relaxed);
    ctx.counters
        .compile_errors
        .store(errors, Ordering::Relaxed);
    ctx.rules.store(Arc::new(out.rules));
    log(
        ctx,
        &format!(
            "rules loaded={} files={} compile_errors={}",
            rule_count, files, errors
        ),
    );
    true
}

fn maybe_reload(ctx: &Ctx) {
    let sig = rules_signature(&ctx.rules_dir);
    {
        let Ok(mut last) = ctx.rules_sig.lock() else {
            return;
        };
        if *last == sig {
            return;
        }
        *last = sig;
    }
    let out = compile_rules(&ctx.rules_dir);
    if install_rules(ctx, out, false) {
        ctx.counters.reloads.fetch_add(1, Ordering::Relaxed);
    }
}

const K_HTML: u16 = 1 << 0;
const K_JS: u16 = 1 << 1;
const K_PHP: u16 = 1 << 2;
const K_PDF: u16 = 1 << 3;
const K_PE: u16 = 1 << 4;
const K_ELF: u16 = 1 << 5;
const K_TEXT: u16 = 1 << 6;
const K_ARCHIVE: u16 = 1 << 7;
const K_BINARY: u16 = 1 << 8;
const K_OFFICE: u16 = 1 << 9;
const K_APK: u16 = 1 << 10;

fn url_ext(url: &str) -> String {
    let path = url
        .split(['?', '#'])
        .next()
        .unwrap_or(url)
        .rsplit('/')
        .next()
        .unwrap_or(url);
    path.rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default()
}

fn classify_request(req: &ScanRequest) -> u16 {
    let ext = url_ext(&req.url);
    let mime = req
        .mime
        .split(';')
        .next()
        .unwrap_or(&req.mime)
        .trim()
        .to_ascii_lowercase();
    let mut k = 0u16;
    let mut mime_specific = false;

    if mime.contains("html") {
        k |= K_HTML;
        mime_specific = true;
    } else if mime.contains("javascript") || mime.contains("ecmascript") {
        k |= K_JS;
        mime_specific = true;
    } else if mime.contains("php") {
        k |= K_PHP;
        mime_specific = true;
    } else if mime.contains("pdf") {
        k |= K_PDF;
        mime_specific = true;
    } else if mime.contains("msdownload")
        || mime.contains("x-executable")
        || mime.contains("x-dosexec")
        || mime.contains("msdos")
    {
        k |= K_PE;
        mime_specific = true;
    } else if mime.contains("x-elf") || mime.contains("x-sharedlib") {
        k |= K_ELF;
        mime_specific = true;
    } else if mime.contains("openxmlformats")
        || mime.contains("officedocument")
        || mime.contains("ms-office")
        || mime.contains("msword")
        || mime.contains("ms-excel")
        || mime.contains("ms-powerpoint")
    {
        k |= K_OFFICE | K_ARCHIVE;
        mime_specific = true;
    } else if mime.contains("android.package-archive") || mime.contains("x-apk") {
        k |= K_APK | K_ARCHIVE;
        mime_specific = true;
    } else if mime.contains("zip")
        || mime.contains("7z")
        || mime.contains("rar")
        || mime.contains("compressed")
        || mime.contains("archive")
    {
        k |= K_ARCHIVE;
        mime_specific = true;
        // 不少服务器把 docx/apk 统一回成 application/zip。此时 MIME 只能
        // 证明它是压缩包，必须再用 URL 后缀补出 Office/APK 语义，否则
        // 侧车只会当普通 zip 放行，压缩条目永远不会进入规则扫描。
        match ext.as_str() {
            "docx" | "docm" | "xlsx" | "xlsm" | "pptx" | "pptm" => k |= K_OFFICE,
            "apk" => k |= K_APK,
            _ => {}
        }
    } else if mime.starts_with("text/") {
        k |= K_TEXT;
    } else if mime.contains("octet-stream") {
        k |= K_BINARY;
    }

    // 只有 MIME 不具体（text/plain、octet-stream、缺失/未知）时才用 URL 后缀补足；
    // 避免 CDN 的 .html 路径把 ELF/PE 误判成网页内容。
    if !mime_specific {
        match ext.as_str() {
            "html" | "htm" | "xhtml" | "shtml" => k |= K_HTML,
            "js" | "mjs" | "cjs" => k |= K_JS,
            "php" | "phtml" | "php5" | "php7" | "phar" => k |= K_PHP,
            "pdf" => k |= K_PDF,
            "exe" | "dll" | "sys" | "scr" | "cpl" | "ocx" | "com" => k |= K_PE,
            "elf" | "so" | "bin" => k |= K_ELF,
            "txt" | "xml" | "json" | "jsp" | "jspx" | "asp" | "aspx" | "cer" | "csr" => {
                k |= K_TEXT
            }
            "zip" | "7z" | "rar" | "gz" | "tgz" | "tar" | "cab" | "xz" | "bz2" => {
                k |= K_ARCHIVE
            }
            "docx" | "docm" | "xlsx" | "xlsm" | "pptx" | "pptm" => {
                k |= K_OFFICE | K_ARCHIVE
            }
            "doc" | "xls" | "ppt" => k |= K_OFFICE,
            "apk" => k |= K_APK | K_ARCHIVE,
            _ => {}
        }
    }

    if k == 0 {
        k |= K_TEXT;
    }
    k
}

fn scope_allows(scope: &str, kinds: u16) -> bool {
    let scope = scope.trim();
    if scope.is_empty() {
        return true;
    }
    for token in scope.split(',') {
        let t = token.trim().to_ascii_lowercase();
        match t.as_str() {
            "" | "any" => return true,
            "html" => {
                if kinds & K_HTML != 0 {
                    return true;
                }
            }
            "js" | "javascript" => {
                if kinds & K_JS != 0 {
                    return true;
                }
            }
            "php" => {
                if kinds & K_PHP != 0 {
                    return true;
                }
            }
            "pdf" => {
                if kinds & K_PDF != 0 {
                    return true;
                }
            }
            "pe" | "exe" | "windows" => {
                if kinds & K_PE != 0 {
                    return true;
                }
            }
            "elf" | "linux" => {
                if kinds & K_ELF != 0 {
                    return true;
                }
            }
            "text" | "txt" => {
                if kinds & (K_TEXT | K_HTML | K_JS | K_PHP) != 0 {
                    return true;
                }
            }
            "archive" | "zip" => {
                if kinds & (K_ARCHIVE | K_OFFICE | K_APK) != 0 {
                    return true;
                }
            }
            "office" | "document" | "doc" | "docx" => {
                if kinds & K_OFFICE != 0 {
                    return true;
                }
            }
            "apk" | "android" => {
                if kinds & K_APK != 0 {
                    return true;
                }
            }
            "binary" => {
                if kinds & (K_BINARY | K_PE | K_ELF | K_ARCHIVE | K_OFFICE | K_APK) != 0 {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

macro_rules! push_hits {
    ($ctx:expr, $results:expr, $kinds:expr, $hits:expr) => {{
        for rule in $results.matching_rules() {
            let meta: BTreeMap<String, String> = rule
                .metadata()
                .map(|(k, v)| {
                    let val = match v {
                        MetaValue::String(s) => s.to_string(),
                        MetaValue::Integer(i) => i.to_string(),
                        MetaValue::Float(f) => f.to_string(),
                        MetaValue::Bool(b) => b.to_string(),
                        MetaValue::Bytes(b) => format!("bytes:{}", b.len()),
                    };
                    (k.to_string(), val)
                })
                .collect();
            let id = rule.identifier().to_string();
            let action = meta_string(&meta, "action", "alert");
            let severity = meta_string(&meta, "severity", "medium");
            let tags = rule.tags().map(|t| t.identifier().to_string()).collect();
            let hit = RuleHit {
                rule: id,
                namespace: rule.namespace().to_string(),
                action,
                severity,
                tags,
                meta,
                entry_kinds: $kinds,
            };
            if !$hits
                .iter()
                .any(|h: &RuleHit| h.rule == hit.rule && h.entry_kinds == hit.entry_kinds)
            {
                if let Ok(mut counts) = $ctx.rule_hits.lock() {
                    *counts.entry(hit.rule.clone()).or_insert(0) += 1;
                }
                $hits.push(hit);
            }
        }
    }};
}

// 只解压 Office/APK 里真正有检测价值的条目，避免整包解压拖慢请求。
fn archive_entry_kind(name: &str, top_kinds: u16) -> u16 {
    let n = name.trim_start_matches('/').to_ascii_lowercase();
    if top_kinds & K_OFFICE != 0 {
        // Office 内嵌 ActiveX/包对象经常是可执行载荷，按 PE 规则再扫一遍。
        if n.starts_with("word/embeddings/") || n.starts_with("word/activex/") {
            return K_PE;
        }
        if n.starts_with("word/")
            || n.starts_with("xl/")
            || n.starts_with("ppt/")
            || n == "[content_types].xml"
        {
            return K_OFFICE;
        }
    }
    if top_kinds & K_APK != 0 {
        // APK 原生库是 ELF，复用 ELF 挖矿/僵尸网络规则。
        if n.starts_with("lib/") && n.ends_with(".so") {
            return K_ELF;
        }
        if n == "androidmanifest.xml"
            || (n.starts_with("classes") && n.ends_with(".dex"))
            || n == "resources.arsc"
            || (n.starts_with("assets/")
                && (n.ends_with(".js")
                    || n.ends_with(".html")
                    || n.ends_with(".htm")
                    || n.ends_with(".json")
                    || n.ends_with(".dex")))
        {
            return K_APK;
        }
    }
    0
}

fn scan_archive(
    ctx: &Ctx,
    req: &ScanRequest,
    body: &[u8],
    top_kinds: u16,
    scanner: &mut yara_x::Scanner<'_>,
    hits: &mut Vec<RuleHit>,
    timed_out: &mut bool,
) {
    if top_kinds & (K_OFFICE | K_APK) == 0 || body.len() < 4 || &body[..4] != b"PK\x03\x04" {
        return;
    }
    ctx.counters.archive_scans.fetch_add(1, Ordering::Relaxed);
    let mut archive = match zip::ZipArchive::new(Cursor::new(body)) {
        Ok(a) => a,
        Err(e) => {
            ctx.counters.archive_skipped.fetch_add(1, Ordering::Relaxed);
            log(
                ctx,
                &format!("archive open failed host={} url={} err={e}", req.host, req.url),
            );
            return;
        }
    };
    const MAX_ENTRIES: usize = 64;
    const MAX_ENTRY_BYTES: usize = 4 * 1024 * 1024;
    const MAX_TOTAL_BYTES: usize = 12 * 1024 * 1024;
    let deadline = Instant::now() + Duration::from_millis(350);
    let mut scanned = 0usize;
    let mut skipped = 0usize;
    let mut total = 0usize;

    for i in 0..archive.len() {
        if i >= MAX_ENTRIES || scanned >= 24 || Instant::now() >= deadline {
            skipped += 1;
            break;
        }
        let mut entry = match archive.by_index(i) {
            Ok(e) => e,
            Err(_) => {
                skipped += 1;
                continue;
            }
        };
        let name = entry.name().to_string();
        let ek = archive_entry_kind(&name, top_kinds);
        if ek == 0 {
            continue;
        }
        let declared = entry.size() as usize;
        if declared > MAX_ENTRY_BYTES || total.saturating_add(declared) > MAX_TOTAL_BYTES {
            skipped += 1;
            continue;
        }
        let mut buf = Vec::with_capacity(declared.min(1024 * 1024));
        if entry.by_ref().take(MAX_ENTRY_BYTES as u64 + 1).read_to_end(&mut buf).is_err()
            || buf.len() > MAX_ENTRY_BYTES
        {
            skipped += 1;
            continue;
        }
        total = total.saturating_add(buf.len());
        if total > MAX_TOTAL_BYTES {
            skipped += 1;
            break;
        }
        scanned += 1;
        ctx.counters.archive_entries.fetch_add(1, Ordering::Relaxed);
        match scanner.scan(&buf) {
            Ok(results) => push_hits!(ctx, results, ek, hits),
            Err(e) => {
                let txt = e.to_string();
                if txt.to_ascii_lowercase().contains("timeout") {
                    *timed_out = true;
                    ctx.counters.timeouts.fetch_add(1, Ordering::Relaxed);
                    break;
                }
                ctx.counters.errors.fetch_add(1, Ordering::Relaxed);
                log(
                    ctx,
                    &format!(
                        "archive entry scan error host={} url={} entry={} err={txt}",
                        req.host, req.url, name
                    ),
                );
            }
        }
    }
    ctx.counters.archive_skipped.fetch_add(skipped as u64, Ordering::Relaxed);
    if scanned > 0 || skipped > 0 {
        log(
            ctx,
            &format!(
                "archive host={} url={} entries={} scanned={} skipped={} hits={}",
                req.host,
                req.url,
                archive.len(),
                scanned,
                skipped,
                hits.len()
            ),
        );
    }
}

fn scan_one(ctx: &Ctx, req: &ScanRequest, body: &[u8]) -> ScanResponse {
    let start = Instant::now();
    let kinds = classify_request(req);
    let rules = ctx.rules.load();
    let mut scanner = Scanner::new(&*rules);
    scanner.set_timeout(ctx.timeout);
    scanner.max_scan_size(ctx.max_bytes);
    let result = scanner.scan(body);
    let elapsed = start.elapsed().as_millis() as u64;
    ctx.counters.last_ms.store(elapsed, Ordering::Relaxed);
    ctx.counters.scans.fetch_add(1, Ordering::Relaxed);

    let mut hits = Vec::new();
    let mut timeout = false;
    match result {
        Ok(results) => push_hits!(ctx, results, kinds, hits),
        Err(e) => {
            let txt = e.to_string();
            if txt.to_ascii_lowercase().contains("timeout") {
                timeout = true;
                ctx.counters.timeouts.fetch_add(1, Ordering::Relaxed);
                log(ctx, &format!("scan timeout host={} url={}", req.host, req.url));
            } else {
                ctx.counters.errors.fetch_add(1, Ordering::Relaxed);
                log(ctx, &format!("scan error host={} url={} err={txt}", req.host, req.url));
            }
        }
    }
    if !timeout {
        scan_archive(ctx, req, body, kinds, &mut scanner, &mut hits, &mut timeout);
    }

    // scope 必须作用于所有命中，而不只是 block/ban_ip。
    // 否则 scope=office 的规则命中普通 JS/HTML 时仍会以 alert 计入 hits，
    // 既污染 LuCI/交叉账本，也会让“安全引擎有告警”看起来像真的。
    let mut scope_denied = false;
    hits.retain(|h| {
        let scope = meta_string(&h.meta, "scope", "any");
        if scope_allows(&scope, h.entry_kinds) {
            true
        } else {
            scope_denied = true;
            false
        }
    });
    let block_eligible = hits
        .iter()
        .any(|h| h.action == "block" || h.action == "ban_ip");
    let blocking = ctx.mode == "enforce" && block_eligible;
    if scope_denied {
        ctx.counters.scope_denied.fetch_add(1, Ordering::Relaxed);
    }

    let action = if blocking {
        "block"
    } else if hits.is_empty() {
        "pass"
    } else {
        "alert"
    };
    let severity = hits
        .iter()
        .map(|h| h.severity.as_str())
        .max_by_key(|s| match *s {
            "critical" => 4,
            "high" => 3,
            "medium" => 2,
            "low" => 1,
            _ => 0,
        })
        .unwrap_or("none")
        .to_string();
    let reason = if scope_denied && hits.is_empty() && !blocking {
        Some("scope_mismatch".to_string())
    } else {
        None
    };
    if !hits.is_empty() {
        ctx.counters.hits.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut last) = ctx.last.lock() {
            *last = format!(
                "{}|{}|{}|{}",
                req.host,
                hits.first().map(|h| h.rule.as_str()).unwrap_or(""),
                severity,
                now_ms()
            );
        }
        if blocking {
            ctx.counters.blocked.fetch_add(1, Ordering::Relaxed);
        }
        log(
            ctx,
            &format!(
                "hit host={} url={} mime={} kinds=0x{:x} rules={} action={} scope_denied={} elapsed={}ms",
                req.host,
                req.url,
                req.mime,
                kinds,
                hits.iter().map(|h| h.rule.as_str()).collect::<Vec<_>>().join(","),
                action,
                scope_denied,
                elapsed
            ),
        );
    }
    ScanResponse {
        id: req.id,
        ok: true,
        error: None,
        hit: !hits.is_empty(),
        scope_denied,
        kinds,
        rule: hits.first().map(|h| h.rule.clone()),
        rules: hits,
        action: action.to_string(),
        severity,
        elapsed_ms: elapsed,
        timeout,
        skipped: false,
        reason,
    }
}

fn handle_conn(mut conn: UnixStream, ctx: Ctx) {
    let _ = conn.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = conn.set_write_timeout(Some(Duration::from_secs(30)));
    let reader = match conn.try_clone() {
        Ok(c) => BufReader::new(c),
        Err(_) => return,
    };
    for line in reader.lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let req: ScanRequest = match serde_json::from_str(&line) {
            Ok(r) => r,
            Err(e) => {
                let resp = json!({"id":0,"ok":false,"error":format!("bad request: {e}"),"hit":false,"action":"pass","severity":"none","elapsed_ms":0,"timeout":false,"skipped":false});
                let _ = writeln!(conn, "{resp}");
                continue;
            }
        };
        if req.body_b64.len() > ctx.max_bytes.saturating_mul(2) {
            ctx.counters.skipped.fetch_add(1, Ordering::Relaxed);
            let resp = ScanResponse {
                id: req.id,
                ok: true,
                error: None,
                hit: false,
                scope_denied: false,
                kinds: 0,
                rules: Vec::new(),
                action: "pass".into(),
                severity: "none".into(),
                rule: None,
                elapsed_ms: 0,
                timeout: false,
                skipped: true,
                reason: Some("body too large".into()),
            };
            let _ = writeln!(conn, "{}", serde_json::to_string(&resp).unwrap_or_default());
            continue;
        }
        let body = match base64::engine::general_purpose::STANDARD.decode(req.body_b64.as_bytes()) {
            Ok(b) => b,
            Err(e) => {
                ctx.counters.errors.fetch_add(1, Ordering::Relaxed);
                let resp = json!({"id":req.id,"ok":false,"error":format!("base64: {e}"),"hit":false,"action":"pass","severity":"none","elapsed_ms":0,"timeout":false,"skipped":false});
                let _ = writeln!(conn, "{resp}");
                continue;
            }
        };
        if body.len() > ctx.max_bytes {
            ctx.counters.skipped.fetch_add(1, Ordering::Relaxed);
            let resp = ScanResponse {
                id: req.id,
                ok: true,
                error: None,
                hit: false,
                scope_denied: false,
                kinds: 0,
                rules: Vec::new(),
                action: "pass".into(),
                severity: "none".into(),
                rule: None,
                elapsed_ms: 0,
                timeout: false,
                skipped: true,
                reason: Some("body exceeds max_kb".into()),
            };
            let _ = writeln!(conn, "{}", serde_json::to_string(&resp).unwrap_or_default());
            continue;
        }
        let resp = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            scan_one(&ctx, &req, &body)
        })) {
            Ok(r) => r,
            Err(p) => {
                ctx.counters.panics.fetch_add(1, Ordering::Relaxed);
                ctx.counters.errors.fetch_add(1, Ordering::Relaxed);
                let msg = p
                    .downcast_ref::<&str>()
                    .map(|s| s.to_string())
                    .or_else(|| p.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| "unknown panic".to_string());
                log(
                    &ctx,
                    &format!("scan panic host={} url={} err={msg}", req.host, req.url),
                );
                ScanResponse {
                    id: req.id,
                    ok: false,
                    error: Some("engine panic".into()),
                    hit: false,
                    scope_denied: false,
                    kinds: 0,
                    rules: Vec::new(),
                    action: "pass".into(),
                    severity: "none".into(),
                    rule: None,
                    elapsed_ms: 0,
                    timeout: false,
                    skipped: false,
                    reason: Some("engine panic".into()),
                }
            }
        };
        if writeln!(conn, "{}", serde_json::to_string(&resp).unwrap_or_default()).is_err() {
            break;
        }
    }
    let _ = conn.shutdown(Shutdown::Both);
}

fn status_loop(ctx: Ctx) {
    loop {
        thread::sleep(Duration::from_millis(1500));
        maybe_reload(&ctx);
        let last = ctx.last.lock().map(|v| v.clone()).unwrap_or_default();
        let rule_hits = ctx
            .rule_hits
            .lock()
            .map(|m| m.clone())
            .unwrap_or_default();
        let body = json!({
            "running": true,
            "mode": ctx.mode,
            "max_kb": ctx.max_bytes / 1024,
            "timeout_ms": ctx.timeout.as_millis(),
            "rules": ctx.counters.rule_count.load(Ordering::Relaxed),
            "rule_files": ctx.counters.rule_files.load(Ordering::Relaxed),
            "compile_errors": ctx.counters.compile_errors.load(Ordering::Relaxed),
            "scans": ctx.counters.scans.load(Ordering::Relaxed),
            "hits": ctx.counters.hits.load(Ordering::Relaxed),
            "blocked": ctx.counters.blocked.load(Ordering::Relaxed),
            "scope_denied": ctx.counters.scope_denied.load(Ordering::Relaxed),
            "reloads": ctx.counters.reloads.load(Ordering::Relaxed),
            "reload_errors": ctx.counters.reload_errors.load(Ordering::Relaxed),
            "timeouts": ctx.counters.timeouts.load(Ordering::Relaxed),
            "skipped": ctx.counters.skipped.load(Ordering::Relaxed),
            "errors": ctx.counters.errors.load(Ordering::Relaxed),
            "archive_scans": ctx.counters.archive_scans.load(Ordering::Relaxed),
            "archive_entries": ctx.counters.archive_entries.load(Ordering::Relaxed),
            "archive_skipped": ctx.counters.archive_skipped.load(Ordering::Relaxed),
            "panics": ctx.counters.panics.load(Ordering::Relaxed),
            "last_ms": ctx.counters.last_ms.load(Ordering::Relaxed),
            "rule_hits": rule_hits,
            "last": last,
            "updated": now_ms()
        });
        if let Some(dir) = ctx.status_path.parent() {
            let _ = fs::create_dir_all(dir);
        }
        let tmp = ctx.status_path.with_extension("tmp");
        if let Ok(mut f) = fs::File::create(&tmp) {
            if f.write_all(body.to_string().as_bytes()).is_ok() {
                let _ = fs::rename(&tmp, &ctx.status_path);
            }
        }
    }
}

fn main() -> io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();

    // 规则编辑器的离线校验入口：只编译指定文件，不启动侧车。
    if let Some(i) = args.iter().position(|a| a == "--check-file") {
        let path = args.get(i + 1).cloned().unwrap_or_default();
        let out = match compile_file(Path::new(&path)) {
            Ok((_rules, count)) => json!({"ok": true, "rules": count}),
            Err(e) => json!({"ok": false, "error": e}),
        };
        println!("{out}");
        return Ok(());
    }

    // 规则编辑器的样例测试入口：编译单条规则并扫描样例文件。
    if let Some(i) = args.iter().position(|a| a == "--test-file") {
        let rule_path = args.get(i + 1).cloned().unwrap_or_default();
        let sample_path = opt(&args, "--sample", "");
        let result = (|| -> Result<serde_json::Value, String> {
            let (rules, count) = compile_file(Path::new(&rule_path))?;
            let sample = fs::read(&sample_path)
                .map_err(|e| format!("read sample {}: {e}", sample_path))?;
            let start = Instant::now();
            let mut scanner = Scanner::new(&rules);
            scanner.set_timeout(Duration::from_secs(2));
            let results = scanner.scan(&sample).map_err(|e| format!("scan: {e}"))?;
            let mut hits = Vec::new();
            for rule in results.matching_rules() {
                let meta: BTreeMap<String, String> = rule
                    .metadata()
                    .map(|(k, v)| {
                        let val = match v {
                            MetaValue::String(s) => s.to_string(),
                            MetaValue::Integer(i) => i.to_string(),
                            MetaValue::Float(f) => f.to_string(),
                            MetaValue::Bool(b) => b.to_string(),
                            MetaValue::Bytes(b) => format!("bytes:{}", b.len()),
                        };
                        (k.to_string(), val)
                    })
                    .collect();
                hits.push(json!({
                    "rule": rule.identifier().to_string(),
                    "namespace": rule.namespace().to_string(),
                    "action": meta_string(&meta, "action", "alert"),
                    "severity": meta_string(&meta, "severity", "medium"),
                    "tags": rule.tags().map(|t| t.identifier().to_string()).collect::<Vec<_>>(),
                }));
            }
            Ok(json!({
                "ok": true,
                "rules": count,
                "hit": !hits.is_empty(),
                "matches": hits,
                "elapsed_ms": start.elapsed().as_millis() as u64,
            }))
        })()
        .unwrap_or_else(|e| json!({"ok": false, "error": e}));
        println!("{result}");
        return Ok(());
    }

    let rules_dir = PathBuf::from(opt(&args, "--rules", "/etc/netsanitizer/yara"));
    let socket = PathBuf::from(opt(&args, "--socket", "/tmp/netsanitizer-yara.sock"));
    let status_path = PathBuf::from(opt(&args, "--status", "/tmp/netsanitizer-yara/status.json"));
    let log_path = PathBuf::from(opt(&args, "--log", "/var/log/netsanitizer-yara.log"));
    let mode = opt(&args, "--mode", "shadow");
    let max_kb: usize = opt(&args, "--max-kb", "5120").parse().unwrap_or(5120);
    let timeout_ms: u64 = opt(&args, "--timeout-ms", "150").parse().unwrap_or(150);
    let _workers: usize = opt(&args, "--workers", "1").parse().unwrap_or(1);

    let _ = fs::create_dir_all(&rules_dir);
    std::panic::set_hook(Box::new(|info| {
        eprintln!("[yara] panic: {info}");
    }));
    let counters = Arc::new(Counters::new());
    let ctx = Ctx {
        rules: Arc::new(ArcSwap::from_pointee(Compiler::new().build())),
        rules_dir: rules_dir.clone(),
        rules_sig: Arc::new(Mutex::new((0, 0, 0))),
        mode,
        max_bytes: max_kb.saturating_mul(1024),
        timeout: Duration::from_millis(timeout_ms),
        status_path,
        log_path,
        counters: counters.clone(),
        last: Arc::new(Mutex::new(String::new())),
        rule_hits: Arc::new(Mutex::new(BTreeMap::new())),
    };
    let out = compile_rules(&rules_dir);
    install_rules(&ctx, out, true);
    if let Ok(mut sig) = ctx.rules_sig.lock() {
        *sig = rules_signature(&rules_dir);
    }

    if let Some(dir) = ctx.status_path.parent() {
        let _ = fs::create_dir_all(dir);
    }
    let _ = fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket)?;
    log(
        &ctx,
        &format!(
            "listen={} rules={} files={} mode={} max_kb={} timeout_ms={}",
            socket.display(),
            ctx.counters.rule_count.load(Ordering::Relaxed),
            ctx.counters.rule_files.load(Ordering::Relaxed),
            ctx.mode,
            max_kb,
            timeout_ms
        ),
    );
    let st = ctx.clone();
    thread::spawn(move || status_loop(st));

    for conn in listener.incoming() {
        match conn {
            Ok(stream) => {
                let c = ctx.clone();
                thread::spawn(move || handle_conn(stream, c));
            }
            Err(e) => log(&ctx, &format!("accept error: {e}")),
        }
    }
    Ok(())
}
