use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use netsanitizer_engine::hls::{filter_mpd, HlsRule};
use netsanitizer_engine::semantic::LinearModel;
use netsanitizer_engine::{RuleSet, SemanticEngine};
use arc_swap::ArcSwap;
use serde_json::json;

static QUEUE_DEPTH: AtomicUsize = AtomicUsize::new(0);
static RELOAD_BUSY: AtomicBool = AtomicBool::new(false);

fn main() {
    let mut args = std::env::args().skip(1);
    let cmd = args.next().unwrap_or_else(|| "help".into());
    match cmd.as_str() {
        "match" => cmd_match(args.collect()),
        "match-batch" => cmd_match_batch(args.collect()),
        "css" => cmd_css(args.collect()),
        "scriptlet" => cmd_scriptlet(args.collect()),
        "extended" => cmd_extended(args.collect()),
        "rewrite" => cmd_rewrite(args.collect()),
        "dash" => cmd_dash(args.collect()),
        "serve" => cmd_serve(args.collect()),
        "help" | "-h" | "--help" => {
            eprintln!(
                "netsanitizer-engine match --rules DIR --url URL [--host HOST] [--dest DEST] [--referer URL] [--method GET]\n\
                 netsanitizer-engine css   --rules DIR --host HOST [--max-bytes N]\n\
                 netsanitizer-engine rewrite --rules DIR --host HOST --body FILE [--sites a.com,b.com] [--custom FILE] [--mode shadow|enforce]\n\
                 netsanitizer-engine dash  --body FILE [--hls REGEX]"
            );
        }
        _ => {
            eprintln!("unknown command: {cmd}");
            std::process::exit(2);
        }
    }
}

fn opt(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

fn req(args: &[String], name: &str) -> String {
    opt(args, name).unwrap_or_else(|| {
        eprintln!("missing {name}");
        std::process::exit(2);
    })
}

fn load_rules(args: &[String]) -> RuleSet {
    let dir = PathBuf::from(req(args, "--rules"));
    // $app 处置开关与 Go 端一致：默认忽略作用域；init.d 在
    // uci netsanitizer.main.app_scope_drop=1 时导出 NETSANITIZER_APP_SCOPE_DROP=1 回退。
    if let Ok(v) = std::env::var("NETSANITIZER_APP_SCOPE_DROP") {
        let on = v.trim() == "1" || v.trim().eq_ignore_ascii_case("true");
        netsanitizer_engine::network::set_app_scope_drop(on);
    }
    let mut rs = RuleSet::new();
    if let Err(e) = rs.load_dir(&dir) {
        eprintln!("load rules failed: {e}");
        std::process::exit(1);
    }
    rs
}

// 本地线性模型与 Go 版同名同格式：{"bias":..., "weights":{...}}。
// 文件不存在或解析失败时退回内置权重，不影响过滤链路启动。
fn load_model(path: Option<String>) -> Option<LinearModel> {
    let path = path?;
    if path.trim().is_empty() {
        return None;
    }
    match std::fs::read(&path) {
        Ok(data) => match serde_json::from_slice::<LinearModel>(&data) {
            Ok(mut m) => {
                // 旧模型文件可能没有新特征权重；用内置权重补齐缺失键，
                // 已训练过的键保持原值，避免升级后把学习结果清零。
                let base = LinearModel::default();
                for (k, v) in &base.weights {
                    m.weights.entry(k.clone()).or_insert(*v);
                }
                if m.bias == 0.0 {
                    m.bias = base.bias;
                }
                eprintln!("semantic model loaded: {path}");
                Some(m)
            }
            Err(e) => {
                eprintln!("semantic model invalid ({path}): {e}; using builtin weights");
                None
            }
        },
        Err(e) => {
            eprintln!("semantic model unavailable ({path}): {e}; using builtin weights");
            None
        }
    }
}

fn cname_list(v: Option<String>) -> Vec<String> {
    v.unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn cmd_match(args: Vec<String>) {
    let rs = load_rules(&args);
    let url = req(&args, "--url");
    let host = opt(&args, "--host").unwrap_or_default();
    let dest = opt(&args, "--dest").unwrap_or_default();
    let referer = opt(&args, "--referer").unwrap_or_default();
    let method = opt(&args, "--method").unwrap_or_else(|| "GET".into());
    let cnames = cname_list(opt(&args, "--cname"));
    let r = rs.match_request_cnames(&host, &url, &dest, &referer, &method, &cnames);
    println!(
        "{}",
        json!({
            "block": r.block,
            "rule": r.rule,
            "exception": r.exception,
            "cached": r.cached,
            "redirect": r.redirect,
            "remove_params": r.remove_params,
            "remove_cookies": r.remove_cookies,
            "remove_headers": r.remove_headers,
            "csp": r.csp,
            "permissions": r.permissions,
            "inline_script": r.inline_script,
            "inline_font": r.inline_font,
            "strip_set_cookie": r.strip_set_cookie,
            "webrtc": r.webrtc,
            "hls": r.hls.iter().map(|h| h.spec.as_str()).collect::<Vec<_>>(),
        })
    );
}

fn cmd_match_batch(args: Vec<String>) {
    use std::io::Read;
    let rs = load_rules(&args);
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input).unwrap();
    let cases: Vec<serde_json::Value> = serde_json::from_str(&input).unwrap_or_else(|e| {
        eprintln!("bad batch json: {e}");
        std::process::exit(2);
    });
    let mut out = Vec::new();
    for c in cases {
        let host = c["host"].as_str().unwrap_or("");
        let url = c["url"].as_str().unwrap_or("");
        let dest = c["dest"].as_str().unwrap_or("");
        let referer = c["referer"].as_str().unwrap_or("");
        let method = c["method"].as_str().unwrap_or("GET");
        let cnames: Vec<String> = c["cnames"]
            .as_array()
            .map(|v| v.iter().filter_map(|x| x.as_str()).map(|x| x.to_string()).collect())
            .unwrap_or_default();
        let r = rs.match_request_cnames(host, url, dest, referer, method, &cnames);
        out.push(json!({
            "block": r.block, "rule": r.rule, "exception": r.exception,
            "redirect": r.redirect, "remove_params": r.remove_params,
            "remove_cookies": r.remove_cookies, "remove_headers": r.remove_headers,
            "csp": r.csp, "permissions": r.permissions,
            "inline_script": r.inline_script, "inline_font": r.inline_font,
            "strip_cookie": r.strip_set_cookie, "webrtc": r.webrtc,
            "hls": r.hls.iter().map(|h| h.spec.as_str()).collect::<Vec<_>>(),
        }));
    }
    println!("{}", serde_json::to_string(&out).unwrap());
}

fn cmd_css(args: Vec<String>) {
    let rs = load_rules(&args);
    let host = req(&args, "--host");
    let max: usize = opt(&args, "--max-bytes")
        .and_then(|v| v.parse().ok())
        .unwrap_or(1536 * 1024);
    let (css, n) = rs.css_for(&host, max);
    println!("{}", json!({"count": n, "css": css.as_str()}));
}

fn cmd_scriptlet(args: Vec<String>) {
    let rs = load_rules(&args);
    let host = req(&args, "--host");
    let max = opt(&args, "--max").and_then(|v| v.parse().ok()).unwrap_or(8);
    println!("{}", json!({"js": rs.scriptlet_js(&host, max)}));
}

fn cmd_extended(args: Vec<String>) {
    let rs = load_rules(&args);
    let host = req(&args, "--host");
    let max: usize = opt(&args, "--max-bytes")
        .and_then(|v| v.parse().ok())
        .unwrap_or(256 * 1024);
    println!("{}", json!({"js": rs.extended_js(&host, max), "count": rs.extended_count()}));
}

fn cmd_dash(args: Vec<String>) {
    let body_path = PathBuf::from(req(&args, "--body"));
    let body = std::fs::read(&body_path).unwrap_or_else(|e| {
        eprintln!("read body failed: {e}");
        std::process::exit(1);
    });
    let spec = opt(&args, "--hls").unwrap_or_default();
    let hrules: Vec<HlsRule> = if spec.is_empty() {
        Vec::new()
    } else {
        HlsRule::parse(&spec).into_iter().collect()
    };
    let (out, removed, changed) = filter_mpd(&body, &hrules);
    println!(
        "{}",
        json!({
            "removed": removed,
            "changed": changed,
            "body": String::from_utf8_lossy(if changed { &out } else { &body }),
        })
    );
}

fn cmd_rewrite(args: Vec<String>) {
    let host = req(&args, "--host");
    let body_path = PathBuf::from(req(&args, "--body"));
    let body = std::fs::read(&body_path).unwrap_or_else(|e| {
        eprintln!("read body failed: {e}");
        std::process::exit(1);
    });
    let sites: Vec<String> = opt(&args, "--sites")
        .unwrap_or_else(|| host.clone())
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let mode = opt(&args, "--mode").unwrap_or_else(|| "shadow".into());
    let level = opt(&args, "--level").unwrap_or_else(|| "standard".into());
    let threshold = opt(&args, "--threshold")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0.85);
    let site_spec = opt(&args, "--site-spec").unwrap_or_default();
    let site_modes = opt(&args, "--site-modes").unwrap_or_default();
    let model = load_model(opt(&args, "--model"));
    let mut sem = SemanticEngine::configured(
        &sites,
        &mode,
        threshold,
        &site_spec,
        &level,
        model,
    );
    sem.set_site_modes(&site_modes);
    if let Some(path) = opt(&args, "--custom") {
        let data = std::fs::read(path).unwrap_or_else(|e| {
            eprintln!("read custom rules failed: {e}");
            std::process::exit(1);
        });
        if let Err(e) = sem.load_custom_json(&data) {
            eprintln!("custom rules invalid: {e}");
            std::process::exit(1);
        }
    }
    let r = sem.rewrite(&host, &body);
    println!(
        "{}",
        json!({
            "dropped": r.dropped,
            "changed": r.changed,
            "candidates": r.candidates,
            "scanned": r.scanned,
            "max_score": r.max_score,
            "top_path": r.top_path,
            "top_reasons": r.top_reasons,
            "threshold": r.threshold,
            "skip": r.skip,
            "body": String::from_utf8_lossy(if r.changed { &r.body } else { &body }),
        })
    );
}


fn build_sem(
    sites: &[String],
    mode: &str,
    threshold: f64,
    site_spec: &str,
    site_modes: &str,
    level: &str,
    custom_path: Option<&str>,
    model_path: Option<&str>,
) -> SemanticEngine {
    let mut sem = SemanticEngine::configured(
        sites, mode, threshold, site_spec, level, load_model(model_path.map(str::to_string)),
    );
    sem.set_site_modes(site_modes);
    if let Some(path) = custom_path {
        match std::fs::read(path)
            .and_then(|d| sem.load_custom_json(&d).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e)))
        {
            Ok(()) => eprintln!("semantic custom rules loaded: {path}"),
            Err(e) => eprintln!("load custom rules failed ({path}): {e}"),
        }
    }
    sem
}

fn worker_count(args: &[String]) -> usize {
    if let Some(n) = opt(args, "--workers").and_then(|v| v.parse::<usize>().ok()) {
        if n > 0 {
            return n.clamp(1, 16);
        }
    }
    std::thread::available_parallelism()
        .map(|n| n.get().clamp(2, 8))
        .unwrap_or(2)
}

/// 共享 sidecar 的运行状态：规则/语义引擎只构建一次，stdio 与 Unix socket
/// 两种入口共用同一份 Arc。socket 模式下每个 Go 实例只持有连接，不再复制规则。
struct EngineState {
    rules: Arc<ArcSwap<RuleSet>>,
    sem: Arc<ArcSwap<SemanticEngine>>,
    rules_dir: PathBuf,
    sites: Vec<String>,
    custom_path: Option<String>,
    model_path: Option<String>,
    mode: String,
    level: String,
    site_spec: String,
    site_modes: String,
    threshold: f64,
    ruleset_id: String,
}

impl EngineState {
    fn handle(&self, line: &str) -> String {
        serve_one(
            line,
            &self.rules,
            &self.sem,
            &self.rules_dir,
            &self.sites,
            self.custom_path.as_deref(),
            self.model_path.as_deref(),
            &self.mode,
            &self.level,
            &self.site_spec,
            &self.site_modes,
            self.threshold,
            &self.ruleset_id,
        )
    }
}

fn trim_heap(stage: &str) {
    // glibc 提供 malloc_trim；Rust 自带 musl 的 libc.a 未导出该符号，
    // musl 版本在构建期直接跳过，避免链接失败。
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        let released = libc::malloc_trim(0);
        if released != 0 {
            eprintln!("heap trim [{stage}]: released pages");
        }
    }
    #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
    let _ = stage;
}

fn cmd_serve(args: Vec<String>) {
    use std::io::BufRead;
    let rules_dir = PathBuf::from(opt(&args, "--rules").unwrap_or_else(|| "/etc/netsanitizer/rules.d".into()));
    let sites: Vec<String> = opt(&args, "--sites")
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let custom_path = opt(&args, "--custom");
    let model_path = opt(&args, "--model");
    let mode = opt(&args, "--mode").unwrap_or_else(|| "shadow".into());
    let level = opt(&args, "--level").unwrap_or_else(|| "standard".into());
    let threshold = opt(&args, "--threshold").and_then(|v| v.parse().ok()).unwrap_or(0.85);
    let site_spec = opt(&args, "--site-spec").unwrap_or_default();
    let site_modes = opt(&args, "--site-modes").unwrap_or_default();
    let ruleset_id = opt(&args, "--ruleset-meta")
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .and_then(|v| v.get("ruleset_id").and_then(|x| x.as_str()).map(str::to_string))
        .unwrap_or_default();

    let mut initial = RuleSet::new();
    if let Err(e) = initial.load_dir(&rules_dir) {
        eprintln!("load rules failed: {e}");
        std::process::exit(1);
    }
    // arc-swap：读路径无锁，reload 一次性原子替换整个规则集。
    let rules = Arc::new(ArcSwap::from_pointee(initial));
    let workers = worker_count(&args);
    // 语义引擎构建后只读，所有 worker 共享一份，避免每个 worker 复制模型/规则。
    let sem = Arc::new(ArcSwap::from_pointee(build_sem(
        &sites, &mode, threshold, &site_spec, &site_modes, &level,
        custom_path.as_deref(), model_path.as_deref(),
    )));

    let state = Arc::new(EngineState {
        rules,
        sem,
        rules_dir,
        sites,
        custom_path,
        model_path,
        mode,
        level,
        site_spec,
        site_modes,
        threshold,
        ruleset_id,
    });
    // 规则解析会临时申请大量哈希表/字符串；解析完成后把空闲页还给内核，
    // 否则 RSS 会长期停留在解析峰值（生产曾到 550MB+）。只回收空闲块，不动活跃规则。
    trim_heap("startup");
    eprintln!("serve workers: {workers}");
    if let Some(path) = opt(&args, "--socket") {
        serve_socket(&path, state, workers);
    } else {
        serve_stdio(state, workers);
    }
}

fn serve_stdio(state: Arc<EngineState>, workers: usize) {
    use std::io::BufRead;
    let stdin = std::io::stdin();
    let mut reader = std::io::BufReader::new(stdin);
    let mut first = String::new();
    if reader.read_line(&mut first).is_err() {
        return;
    }
    // 可选二进制握手：Go 客户端先发 {"cmd":"ipc","binary":true}，Rust 回一行 JSON 后
    // 双方改用 4 字节大端长度 + JSON 帧，避免每行换行/文本解析的固定开销。
    let mut binary = false;
    let mut pending_first = first.trim().to_string();
    if let Ok(v) = sonic_rs::from_str::<serde_json::Value>(&pending_first) {
        if v["cmd"].as_str() == Some("ipc") && v["binary"].as_bool() == Some(true) {
            use std::io::Write;
            let id = v.get("id").cloned().unwrap_or(serde_json::Value::Null);
            let resp = json!({
                "id": id, "ok": true,
                "result": {"binary": true, "max_frame": 4 * 1024 * 1024u64}
            }).to_string();
            let mut out = std::io::stdout().lock();
            if writeln!(out, "{resp}").is_ok() && out.flush().is_ok() {
                binary = true;
                pending_first.clear();
                eprintln!("serve ipc: binary");
            }
        }
    }
    let binary_flag = Arc::new(AtomicBool::new(binary));
    // crossbeam 的有界 MPMC 队列：多个 worker 直接抢同一个 receiver，不再用 Mutex 串行化。
    let (tx, rx) = crossbeam_channel::bounded::<String>(1024);
    // 单独的 writer 线程拥有 stdout，worker 只投递完整响应行，避免 stdout 锁竞争。
    let (out_tx, out_rx) = crossbeam_channel::bounded::<String>(1024);
    let writer_binary = binary_flag.clone();
    let writer = std::thread::spawn(move || {
        use std::io::{BufWriter, Write};
        let stdout = std::io::stdout();
        let mut w = BufWriter::new(stdout.lock());
        while let Ok(resp) = out_rx.recv() {
            let ok = if writer_binary.load(Ordering::Acquire) {
                let bytes = resp.as_bytes();
                let header = (bytes.len() as u32).to_be_bytes();
                w.write_all(&header).is_ok() && w.write_all(bytes).is_ok()
            } else {
                writeln!(w, "{resp}").is_ok()
            };
            // 持续高并发时不能按“队列里还有就继续攒”的方式延迟 flush，
            // 否则尾批响应会被压到所有请求算完才发，触发 Go 侧超时。
            if !ok || w.flush().is_err() {
                break;
            }
        }
    });
    let mut handles = Vec::new();
    for _ in 0..workers {
        let rx = rx.clone();
        let out_tx = out_tx.clone();
        let state = state.clone();
        handles.push(std::thread::spawn(move || {
            for line in rx {
                QUEUE_DEPTH.fetch_sub(1, Ordering::Relaxed);
                let resp = state.handle(&line);
                if out_tx.send(resp).is_err() {
                    break;
                }
            }
        }));
    }
    if binary {
        while let Ok(Some(line)) = read_binary_frame(&mut reader) {
            if line.trim().is_empty() {
                continue;
            }
            QUEUE_DEPTH.fetch_add(1, Ordering::Relaxed);
            if tx.send(line).is_err() {
                QUEUE_DEPTH.fetch_sub(1, Ordering::Relaxed);
                break;
            }
        }
    } else {
        if !pending_first.is_empty() {
            QUEUE_DEPTH.fetch_add(1, Ordering::Relaxed);
            if tx.send(pending_first).is_err() {
                QUEUE_DEPTH.fetch_sub(1, Ordering::Relaxed);
            }
        } else {
            loop {
                let mut line = String::new();
                let n = reader.read_line(&mut line).unwrap_or(0);
                if n == 0 {
                    break;
                }
                if line.trim().is_empty() {
                    continue;
                }
                QUEUE_DEPTH.fetch_add(1, Ordering::Relaxed);
                if tx.send(line).is_err() {
                    QUEUE_DEPTH.fetch_sub(1, Ordering::Relaxed);
                    break;
                }
            }
        }
    }
    drop(tx);
    for h in handles {
        let _ = h.join();
    }
    drop(out_tx);
    let _ = writer.join();
}

/// Unix socket 共享模式：一个 sidecar 进程同时服务多个 Go 实例。
/// 请求带连接 id 进入全局队列，worker 共享同一份规则/语义引擎，响应按连接回送。
fn serve_socket(path: &str, state: Arc<EngineState>, workers: usize) {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    let _ = std::fs::remove_file(path);
    let listener = match UnixListener::bind(path) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("bind socket {path} failed: {e}");
            std::process::exit(1);
        }
    };
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660));
    eprintln!("serve socket: {path} workers={workers}");

    let (job_tx, job_rx) = crossbeam_channel::bounded::<(usize, String)>(1024);
    let (out_tx, out_rx) = crossbeam_channel::unbounded::<(usize, String)>();
    let mut handles = Vec::new();
    for _ in 0..workers {
        let rx = job_rx.clone();
        let out_tx = out_tx.clone();
        let state = state.clone();
        handles.push(std::thread::spawn(move || {
            for (cid, line) in rx {
                QUEUE_DEPTH.fetch_sub(1, Ordering::Relaxed);
                let resp = state.handle(&line);
                if out_tx.send((cid, resp)).is_err() {
                    break;
                }
            }
        }));
    }

    let clients: Arc<Mutex<HashMap<usize, crossbeam_channel::Sender<String>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let dispatcher_clients = clients.clone();
    let dispatcher = std::thread::spawn(move || {
        while let Ok((cid, resp)) = out_rx.recv() {
            let tx = dispatcher_clients.lock().ok().and_then(|m| m.get(&cid).cloned());
            if let Some(tx) = tx {
                let _ = tx.send(resp);
            }
        }
    });

    let mut cid = 0usize;
    for conn in listener.incoming() {
        match conn {
            Ok(conn) => {
                cid += 1;
                let id = cid;
                let job_tx = job_tx.clone();
                let clients = clients.clone();
                std::thread::spawn(move || {
                    serve_socket_conn(id, conn, job_tx, clients);
                });
            }
            Err(e) => eprintln!("accept socket: {e}"),
        }
    }
    drop(job_tx);
    for h in handles {
        let _ = h.join();
    }
    drop(out_tx);
    let _ = dispatcher.join();
}

fn serve_socket_conn(
    cid: usize,
    conn: std::os::unix::net::UnixStream,
    job_tx: crossbeam_channel::Sender<(usize, String)>,
    clients: Arc<Mutex<HashMap<usize, crossbeam_channel::Sender<String>>>>,
) {
    use std::io::{BufRead, BufReader, Write};
    let mut writer_conn = match conn.try_clone() {
        Ok(c) => c,
        Err(_) => return,
    };
    let mut reader = BufReader::new(conn);
    let mut first = String::new();
    if reader.read_line(&mut first).is_err() {
        return;
    }
    let mut binary = false;
    let mut pending_first = first.trim().to_string();
    if let Ok(v) = sonic_rs::from_str::<serde_json::Value>(&pending_first) {
        if v["cmd"].as_str() == Some("ipc") && v["binary"].as_bool() == Some(true) {
            let id = v.get("id").cloned().unwrap_or(serde_json::Value::Null);
            let resp = json!({
                "id": id, "ok": true,
                "result": {"binary": true, "max_frame": 4 * 1024 * 1024u64}
            }).to_string();
            if writeln!(writer_conn, "{resp}").is_ok() && writer_conn.flush().is_ok() {
                binary = true;
                pending_first.clear();
            }
        }
    }

    let binary_flag = Arc::new(AtomicBool::new(binary));
    let (ctx, crx) = crossbeam_channel::unbounded::<String>();
    if let Ok(mut m) = clients.lock() {
        m.insert(cid, ctx);
    }
    std::thread::spawn(move || {
        use std::io::{BufWriter, Write};
        let mut w = BufWriter::new(writer_conn);
        while let Ok(resp) = crx.recv() {
            let ok = if binary_flag.load(Ordering::Acquire) {
                let bytes = resp.as_bytes();
                let header = (bytes.len() as u32).to_be_bytes();
                w.write_all(&header).is_ok() && w.write_all(bytes).is_ok()
            } else {
                writeln!(w, "{resp}").is_ok()
            };
            if !ok || w.flush().is_err() {
                break;
            }
        }
    });

    if !pending_first.is_empty() {
        QUEUE_DEPTH.fetch_add(1, Ordering::Relaxed);
        if job_tx.send((cid, pending_first)).is_err() {
            QUEUE_DEPTH.fetch_sub(1, Ordering::Relaxed);
        }
    }
    if binary {
        while let Ok(Some(line)) = read_binary_frame(&mut reader) {
            if line.trim().is_empty() {
                continue;
            }
            QUEUE_DEPTH.fetch_add(1, Ordering::Relaxed);
            if job_tx.send((cid, line)).is_err() {
                QUEUE_DEPTH.fetch_sub(1, Ordering::Relaxed);
                break;
            }
        }
    } else {
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).unwrap_or(0);
            if n == 0 {
                break;
            }
            if line.trim().is_empty() {
                continue;
            }
            QUEUE_DEPTH.fetch_add(1, Ordering::Relaxed);
            if job_tx.send((cid, line)).is_err() {
                QUEUE_DEPTH.fetch_sub(1, Ordering::Relaxed);
                break;
            }
        }
    }
    if let Ok(mut m) = clients.lock() {
        m.remove(&cid);
    }
}

fn read_binary_frame<R: std::io::Read>(r: &mut R) -> std::io::Result<Option<String>> {
    use std::io::ErrorKind;
    let mut header = [0u8; 4];
    match r.read_exact(&mut header) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_be_bytes(header) as usize;
    if len == 0 || len > 4 * 1024 * 1024 {
        return Err(std::io::Error::new(ErrorKind::InvalidData, "bad frame length"));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
}

#[allow(clippy::too_many_arguments)]
fn serve_one(
    line: &str,
    rules: &Arc<ArcSwap<RuleSet>>,
    sem: &Arc<ArcSwap<SemanticEngine>>,
    rules_dir: &PathBuf,
    sites: &[String],
    custom_path: Option<&str>,
    model_path: Option<&str>,
    mode: &str,
    level: &str,
    site_spec: &str,
    site_modes: &str,
    threshold: f64,
    ruleset_id: &str,
) -> String {
    let req: serde_json::Value = match sonic_rs::from_str(line) {
        Ok(v) => v,
        Err(e) => return json!({"ok": false, "error": format!("bad json: {e}")}).to_string(),
    };
    let id = req.get("id").cloned().unwrap_or(serde_json::Value::Null);
    let cmd = req["cmd"].as_str().unwrap_or("");
    let result = match cmd {
        "ping" => {
            let rs = rules.load_full();
            Ok(json!({
                "pong": true,
                "rules": rs.rule_count(),
                "css": rs.cosmetic.count(),
                "pid": std::process::id(),
                "shared": true,
                "workers": std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1),
                "ruleset_id": ruleset_id,
            }))
        }
        "stats" => {
            let rs = rules.load_full();
            let (hits, misses, fallback_candidates, cache_entries) = rs.match_stats();
            let m = rs.match_metrics();
            Ok(json!({
                "cache_hits": hits,
                "cache_misses": misses,
                "cache_entries": cache_entries,
                "cache_base_hits": m.cache_base_hits,
                "cache_evictions": m.cache_evictions,
                "cache_hit_avg_ns": m.cache_hit_avg_ns,
                "fallback_candidates": fallback_candidates,
                "fallback_index_adds": fallback_candidates,
                "fallback_unindexed": m.fallback_unindexed,
                "candidates_total": m.candidates_total,
                "rules_evaluated": m.rules_evaluated,
                "match_ops": m.match_ops,
                "match_avg_ns": m.match_avg_ns,
                "match_p50_ns": m.match_p50_ns,
                "match_p95_ns": m.match_p95_ns,
                "match_p99_ns": m.match_p99_ns,
                "regex_compiled": netsanitizer_engine::network::regex_compiled(),
                "queue_depth": QUEUE_DEPTH.load(Ordering::Relaxed),
                "rules": rs.rule_count(),
                "ruleset_id": ruleset_id,
            }))
        }
        "match" => {
            let rs = rules.load_full();
            let host = req["host"].as_str().unwrap_or("");
            let url = req["url"].as_str().unwrap_or("");
            let dest = req["dest"].as_str().unwrap_or("");
            let referer = req["referer"].as_str().unwrap_or("");
            let method = req["method"].as_str().unwrap_or("GET");
            let cnames: Vec<String> = req["cnames"]
                .as_array()
                .map(|v| v.iter().filter_map(|x| x.as_str()).map(|x| x.to_string()).collect())
                .unwrap_or_default();
            let r = rs.match_request_cnames(host, url, dest, referer, method, &cnames);
            let replace = r.replace.as_ref().map(|rp| json!({"src": rp.src, "repl": rp.repl}));
            let url_transform = r.url_transform.as_ref().map(|rp| json!({"src": rp.src, "repl": rp.repl}));
            Ok(json!({
                "block": r.block, "rule": r.rule, "exception": r.exception, "cached": r.cached,
                "redirect": r.redirect, "replace": replace, "url_transform": url_transform,
                "remove_params": r.remove_params,
                "remove_cookies": r.remove_cookies, "remove_headers": r.remove_headers,
                "csp": r.csp, "permissions": r.permissions,
                "inline_script": r.inline_script, "inline_font": r.inline_font,
                "strip_cookie": r.strip_set_cookie, "set_cookie_names": r.set_cookie_names,
                "webrtc": r.webrtc,
                "hls": r.hls.iter().map(|h| h.spec.as_str()).collect::<Vec<_>>(),
            }))
        }
        "dash" => {
            let body = req["body"].as_str().unwrap_or("");
            let specs: Vec<String> = req["rules"]
                .as_array()
                .map(|v| v.iter().filter_map(|x| x.as_str()).map(|s| s.to_string()).collect())
                .unwrap_or_default();
            let hrules: Vec<HlsRule> = specs.iter().filter_map(|s| HlsRule::parse(s)).collect();
            let (out, removed, changed) = filter_mpd(body.as_bytes(), &hrules);
            Ok(json!({
                "removed": removed,
                "changed": changed,
                "body": if changed { String::from_utf8_lossy(&out).into_owned() } else { String::new() },
            }))
        }
        "css" => {
            let rs = rules.load_full();
            let host = req["host"].as_str().unwrap_or("");
            let max = req["max_bytes"].as_u64().unwrap_or(1536 * 1024) as usize;
            let (css, n) = rs.css_for(host, max);
            Ok(json!({"count": n, "css": css.as_str()}))
        }
        "scriptlet" => {
            let rs = rules.load_full();
            let host = req["host"].as_str().unwrap_or("");
            let max = req["max"].as_u64().unwrap_or(8) as usize;
            Ok(json!({"js": rs.scriptlet_js(host, max)}))
        }
        "extended" => {
            let rs = rules.load_full();
            let host = req["host"].as_str().unwrap_or("");
            let max = req["max_bytes"].as_u64().unwrap_or(256 * 1024) as usize;
            Ok(json!({"js": rs.extended_js(host, max), "count": rs.extended_count()}))
        }
        "webrtc" => {
            let rs = rules.load_full();
            let host = req["host"].as_str().unwrap_or("");
            Ok(json!({"webrtc": rs.webrtc_for(host)}))
        }
        "rewrite" => {
            let engine = sem.load_full();
            let host = req["host"].as_str().unwrap_or("");
            let body = req["body"].as_str().unwrap_or("");
            let r = engine.rewrite(host, body.as_bytes());
            Ok(json!({
                "dropped": r.dropped, "changed": r.changed,
                "candidates": r.candidates,
                "scanned": r.scanned,
                "max_score": r.max_score,
                "top_path": r.top_path,
                "top_reasons": r.top_reasons,
                "threshold": r.threshold,
                "skip": r.skip,
                "body": if r.changed { String::from_utf8_lossy(&r.body).into_owned() } else { String::new() },
            }))
        }
        "reload" => {
            // 共享 sidecar 会被多个 Go 实例在热重载时同时通知；同一时间只允许
            // 一个重建线程，其余请求直接返回 coalesced，避免 4 份规则重复解析。
            if RELOAD_BUSY.swap(true, Ordering::AcqRel) {
                return json!({"id": id, "ok": true, "result": {"reloaded": true, "async": true, "coalesced": true}}).to_string();
            }
            let dir = rules_dir.clone();
            let sites2 = sites.to_vec();
            let custom2 = custom_path.map(str::to_string);
            let model2 = model_path.map(str::to_string);
            let mode2 = mode.to_string();
            let level2 = level.to_string();
            let spec2 = site_spec.to_string();
            let modes2 = site_modes.to_string();
            let rules_slot = rules.clone();
            let sem_slot = sem.clone();
            std::thread::spawn(move || {
                let mut fresh = RuleSet::new();
                match fresh.load_dir(&dir) {
                    Ok(()) => {
                        rules_slot.store(Arc::new(fresh));
                        let next = build_sem(
                            &sites2, &mode2, threshold, &spec2, &modes2, &level2,
                            custom2.as_deref(), model2.as_deref(),
                        );
                        sem_slot.store(Arc::new(next));
                        // 热重载后旧规则集可能仍被在途请求短暂持有；先尝试归还空闲页，
                        // 下一轮请求结束后再 trim 一次，避免新规则 + 旧规则双份常驻。
                        trim_heap("reload");
                        std::thread::spawn(|| {
                            std::thread::sleep(std::time::Duration::from_secs(3));
                            trim_heap("reload-delayed");
                        });
                        eprintln!("reload done");
                    }
                    Err(e) => eprintln!("reload failed: {e}"),
                }
                RELOAD_BUSY.store(false, Ordering::Release);
            });
            Ok(json!({"reloaded": true, "async": true}))
        }
        _ => Err(format!("unknown cmd: {cmd}")),
    };
    match result {
        Ok(v) => json!({"id": id, "ok": true, "result": v}).to_string(),
        Err(e) => json!({"id": id, "ok": false, "error": e}).to_string(),
    }

}
