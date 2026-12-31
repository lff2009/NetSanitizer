//! 双边缘熔断器：Rust 主边缘 + Go 备用边缘（双向热备）。
//!
//! 工作方式：
//! - Rust 与 Go 同时预启动，分别监听不同端口；
//! - 本进程只做健康探测与“切换命令”调用，不直接杀进程；
//! - Rust 连续失败达到阈值后调用切换脚本，把 nft/DNS 指到 Go；
//! - Go 侧连续失败（或切换后自检不通过）时切回 Rust，保证“谁挂了都有人兜”；
//! - Rust 恢复后默认不自动切回，避免抖动；`--auto-recover` 可开启。
//!
//! 健康判定不再只看“端口能连”：还要求状态文件在 `--stale-secs` 内更新过
//! （进程活着但不干活时不写状态），并可选做一次真实 DNS 查询。
//!
//! 本进程不依赖 rama/tokio，方便随 `netsanitizer-guard` 一起静态编译。

use serde::Serialize;
use std::fs;
use std::net::{TcpStream, ToSocketAddrs, UdpSocket};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
enum Backend {
    Rust,
    Go,
}

impl Backend {
    fn as_str(self) -> &'static str {
        match self {
            Backend::Rust => "rust",
            Backend::Go => "go",
        }
    }
}

/// 单个后端的健康快照。`ok` 才是切换判据：端口可连 + 状态新鲜 + DNS 探针通过。
#[derive(Debug, Clone, Copy, Default, Serialize)]
struct Health {
    tcp: bool,
    fresh: bool,
    /// 状态文件多久没更新（秒）；读不到状态文件时为 None。
    age_secs: Option<u64>,
    /// DNS 探针结果；未配置探针时为 None。
    dns: Option<bool>,
}

impl Health {
    fn ok(&self) -> bool {
        self.tcp && self.fresh && self.dns != Some(false)
    }
}

/// 切换后的端到端自检结果：光“进程活着”不算切换成功，要能真拦截、真放行。
#[derive(Debug, Clone, Serialize)]
struct SelfCheck {
    ts: u64,
    backend: Backend,
    tcp: bool,
    status_fresh: bool,
    dns: bool,
    nft_ok: bool,
    blocked_ok: bool,
    allowed_ok: bool,
    ok: bool,
    note: String,
}

#[derive(Debug, Serialize)]
struct SupervisorStatus {
    active: Backend,
    rust_ok: bool,
    go_ok: bool,
    rust_failures: u32,
    go_failures: u32,
    switches: u64,
    last_switch_epoch: u64,
    last_error: String,
    uptime_secs: u64,
    rust_tcp: bool,
    rust_fresh: bool,
    rust_age_secs: Option<u64>,
    rust_dns_ok: Option<bool>,
    go_tcp: bool,
    go_fresh: bool,
    go_age_secs: Option<u64>,
    go_dns_ok: Option<bool>,
    /// 故障接管标记（uci netsanitizer.main.edge_failover），空表示无故障接管。
    failover: String,
    last_selftest: Option<SelfCheck>,
}

struct Config {
    rust_health: String,
    go_health: String,
    rust_tcp: String,
    go_tcp: String,
    rust_h3: String,
    go_h3: String,
    rust_dns: String,
    go_dns: String,
    rust_status: String,
    go_status: String,
    stale_secs: u64,
    probe_domain: String,
    probe_blocked: String,
    probe_allowed: String,
    self_check: bool,
    switch_cmd: String,
    interval: Duration,
    fail_threshold: u32,
    recover_threshold: u32,
    auto_recover: bool,
    initial: Backend,
    status_path: String,
}

impl Config {
    fn from_args(args: &[String]) -> Result<Self, String> {
        let rust_health =
            arg(args, "--rust-health").unwrap_or_else(|| "127.0.0.1:19090".to_string());
        let go_health = arg(args, "--go-health").unwrap_or_else(|| "127.0.0.1:19091".to_string());
        let rust_tcp = arg(args, "--rust-tcp").unwrap_or_else(|| "18080".to_string());
        let go_tcp = arg(args, "--go-tcp").unwrap_or_else(|| "18081".to_string());
        let rust_h3 = arg(args, "--rust-h3").unwrap_or_else(|| "18443".to_string());
        let go_h3 = arg(args, "--go-h3").unwrap_or_else(|| "18444".to_string());
        let rust_dns = arg(args, "--rust-dns").unwrap_or_else(|| "15353".to_string());
        let go_dns = arg(args, "--go-dns").unwrap_or_else(|| "15354".to_string());
        let rust_status =
            arg(args, "--rust-status").unwrap_or_else(|| "/tmp/netsanitizer-28080.status".to_string());
        let go_status =
            arg(args, "--go-status").unwrap_or_else(|| "/tmp/netsanitizer-18080.status".to_string());
        // Go 侧状态约每 6s 刷一次、Rust 约每 3s；15s 内没更新即视为僵死，
        // 能抓住“进程在、但流量/规则线程卡住”的假活。
        let stale_secs = arg(args, "--stale-secs")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(15)
            .max(5);
        let probe_domain = arg(args, "--probe-domain").unwrap_or_default();
        let probe_blocked =
            arg(args, "--probe-blocked").unwrap_or_else(|| "p3-ad-sign.byteimg.com".to_string());
        let probe_allowed =
            arg(args, "--probe-allowed").unwrap_or_else(|| "www.baidu.com".to_string());
        let self_check = !args.iter().any(|a| a == "--no-self-check");
        let switch_cmd =
            arg(args, "--switch-cmd").unwrap_or_else(|| "/usr/bin/netsanitizer-edge-apply".to_string());
        let interval = arg(args, "--interval")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(2);
        let fail_threshold = arg(args, "--fail-threshold")
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(3);
        let recover_threshold = arg(args, "--recover-threshold")
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(30);
        let auto_recover = args.iter().any(|a| a == "--auto-recover");
        let initial = match arg(args, "--initial").as_deref() {
            Some("go") => Backend::Go,
            Some("rust") => Backend::Rust,
            _ => match fs::read_to_string("/tmp/netsanitizer-edge-active")
                .ok()
                .map(|s| s.trim().to_string())
                .as_deref()
            {
                Some("go") => Backend::Go,
                _ => Backend::Rust,
            },
        };
        let status_path =
            arg(args, "--status").unwrap_or_else(|| "/tmp/netsanitizer-edge-supervisor.json".to_string());

        if !std::path::Path::new(&switch_cmd).exists() && !switch_cmd.contains(' ') {
            return Err(format!("switch command not found: {switch_cmd}"));
        }

        Ok(Self {
            rust_health,
            go_health,
            rust_tcp,
            go_tcp,
            rust_h3,
            go_h3,
            rust_dns,
            go_dns,
            rust_status,
            go_status,
            stale_secs,
            probe_domain,
            probe_blocked,
            probe_allowed,
            self_check,
            switch_cmd,
            interval: Duration::from_secs(interval.max(1)),
            fail_threshold: fail_threshold.max(1),
            recover_threshold: recover_threshold.max(1),
            auto_recover,
            initial,
            status_path,
        })
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cfg = match Config::from_args(&args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("netsanitizer-edge-supervisor: {e}");
            std::process::exit(2);
        }
    };
    // 一次性自检模式：不给 supervisor 常驻，只跑端到端检查并打印结果（运维/演练用）。
    if args.iter().any(|a| a == "--check-once") {
        let h = probe_backend(&cfg, cfg.initial);
        let sc = self_check(&cfg, cfg.initial, &h);
        println!(
            "{}",
            serde_json::to_string_pretty(&sc).unwrap_or_else(|_| "{}".to_string())
        );
        std::process::exit(if sc.ok { 0 } else { 1 });
    }
    // 手动切换模式：netsanitizer-edge-supervisor --switch go|rust
    if let Some(pos) = args.iter().position(|a| a == "--switch") {
        let target = match args.get(pos + 1).map(|s| s.as_str()) {
            Some("go") => Backend::Go,
            Some("rust") => Backend::Rust,
            _ => {
                eprintln!("usage: netsanitizer-edge-supervisor --switch <go|rust>");
                std::process::exit(2);
            }
        };
        match switch_backend(&cfg, target) {
            Ok(()) => {
                println!("switched to {}", target.as_str());
                std::process::exit(0);
            }
            Err(e) => {
                eprintln!("switch failed: {e}");
                std::process::exit(1);
            }
        }
    }
    if let Err(e) = run(cfg) {
        eprintln!("netsanitizer-edge-supervisor: {e}");
        std::process::exit(1);
    }
}

fn run(cfg: Config) -> Result<(), String> {
    let started = Instant::now();
    let mut active = cfg.initial;
    let mut rust_failures = 0u32;
    let mut go_failures = 0u32;
    let mut rust_recover = 0u32;
    let mut switches = 0u64;
    let mut last_switch = 0u64;
    let mut last_error = String::new();
    let mut last_selftest: Option<SelfCheck> = None;
    let mut rust_h = Health::default();
    let mut go_h = Health::default();

    // 启动即自检：切换刚落地时（/tmp/netsanitizer-edge-switching 还在）必须确认
    // 新边缘真的在拦截，否则回滚，避免“切过去了但没过滤”。
    if cfg.self_check {
        for attempt in 0..3 {
            std::thread::sleep(Duration::from_secs(if attempt == 0 { 5 } else { 8 }));
            rust_h = probe_backend(&cfg, Backend::Rust);
            go_h = probe_backend(&cfg, Backend::Go);
            let sc = self_check(&cfg, active, if active == Backend::Rust { &rust_h } else { &go_h });
            if sc.ok {
                last_selftest = Some(sc);
                break;
            }
            last_error = format!("post-switch self-check failed: {}", sc.note);
            last_selftest = Some(sc);
            // Go 接管期间自检不过且 Rust 健康 → 立刻回滚，避免长时间无过滤。
            if active == Backend::Go && rust_h.ok() && may_rollback() {
                match switch_backend(&cfg, Backend::Rust) {
                    Ok(()) => {
                        active = Backend::Rust;
                        switches = switches.saturating_add(1);
                        last_switch = now_epoch();
                        let _ = fs::write(ROLLBACK_TS, now_epoch().to_string());
                        break;
                    }
                    Err(e) => last_error = format!("rollback to rust failed: {e}"),
                }
            }
        }
        // 自检跑完（无论通过与否）都清掉“切换中”标记，让 DNS 接管恢复正常路径。
        let _ = fs::remove_file(SWITCHING_FLAG);
    }
    // 启动时先落地一次状态，便于 LuCI/脚本在第一个探测周期前读取。
    write_status(
        &cfg,
        &SupervisorStatus {
            active,
            rust_ok: rust_h.ok(),
            go_ok: go_h.ok(),
            rust_failures,
            go_failures,
            switches,
            last_switch_epoch: last_switch,
            last_error: last_error.clone(),
            uptime_secs: started.elapsed().as_secs(),
            rust_tcp: rust_h.tcp,
            rust_fresh: rust_h.fresh,
            rust_age_secs: rust_h.age_secs,
            rust_dns_ok: rust_h.dns,
            go_tcp: go_h.tcp,
            go_fresh: go_h.fresh,
            go_age_secs: go_h.age_secs,
            go_dns_ok: go_h.dns,
            failover: read_failover(),
            last_selftest: last_selftest.clone(),
        },
    )?;

    loop {
        rust_h = probe_backend(&cfg, Backend::Rust);
        go_h = probe_backend(&cfg, Backend::Go);
        let rust_ok = rust_h.ok();
        let go_ok = go_h.ok();
        if rust_ok {
            rust_failures = 0;
            rust_recover = rust_recover.saturating_add(1);
        } else {
            rust_failures = rust_failures.saturating_add(1);
            rust_recover = 0;
        }
        if go_ok {
            go_failures = 0;
        } else {
            go_failures = go_failures.saturating_add(1);
        }

        let mut need_switch: Option<Backend> = None;
        match active {
            Backend::Rust => {
                if rust_failures >= cfg.fail_threshold {
                    if go_ok {
                        need_switch = Some(Backend::Go);
                    } else {
                        last_error = "rust down and go standby unhealthy".to_string();
                    }
                }
            }
            Backend::Go => {
                if cfg.auto_recover && rust_ok && rust_recover >= cfg.recover_threshold {
                    need_switch = Some(Backend::Rust);
                }
                if !go_ok && go_failures >= cfg.fail_threshold && rust_ok {
                    need_switch = Some(Backend::Rust);
                }
            }
        }

        if let Some(next) = need_switch {
            if next != active {
                match switch_backend(&cfg, next) {
                    Ok(()) => {
                        active = next;
                        switches = switches.saturating_add(1);
                        last_switch = now_epoch();
                        last_error.clear();
                        println!(
                            "netsanitizer-edge-supervisor: switched to {} after rust_fail={} go_fail={}",
                            active.as_str(),
                            rust_failures,
                            go_failures
                        );
                        // 切换后立刻自检一次，结果进状态文档供概览/排障读取。
                        std::thread::sleep(Duration::from_secs(4));
                        let h = probe_backend(&cfg, active);
                        let sc = self_check(&cfg, active, &h);
                        if !sc.ok {
                            last_error = format!("self-check after switch: {}", sc.note);
                        }
                        last_selftest = Some(sc);
                    }
                    Err(e) => {
                        last_error = format!("switch to {} failed: {e}", next.as_str());
                        eprintln!("netsanitizer-edge-supervisor: {last_error}");
                    }
                }
            }
        }

        write_status(
            &cfg,
            &SupervisorStatus {
                active,
                rust_ok: rust_h.ok(),
                go_ok: go_h.ok(),
                rust_failures,
                go_failures,
                switches,
                last_switch_epoch: last_switch,
                last_error: last_error.clone(),
                uptime_secs: started.elapsed().as_secs(),
                rust_tcp: rust_h.tcp,
                rust_fresh: rust_h.fresh,
                rust_age_secs: rust_h.age_secs,
                rust_dns_ok: rust_h.dns,
                go_tcp: go_h.tcp,
                go_fresh: go_h.fresh,
                go_age_secs: go_h.age_secs,
                go_dns_ok: go_h.dns,
                failover: read_failover(),
                last_selftest: last_selftest.clone(),
            },
        )?;

        std::thread::sleep(cfg.interval);
    }
}

const ROLLBACK_TS: &str = "/tmp/netsanitizer-edge-rollback.ts";
/// 切换中标记：存在期间 init.d/netsanitizer 不会把 dnsmasq 还原成无过滤上游。
const SWITCHING_FLAG: &str = "/tmp/netsanitizer-edge-switching";

/// 回滚节流：5 分钟内只允许一次自动回滚，避免两个后端都半死时来回抖。
fn may_rollback() -> bool {
    let now = now_epoch();
    if let Ok(s) = fs::read_to_string(ROLLBACK_TS) {
        if let Ok(prev) = s.trim().parse::<u64>() {
            if now.saturating_sub(prev) < 300 {
                return false;
            }
        }
    }
    true
}

fn read_failover() -> String {
    Command::new("uci")
        .args(["-q", "get", "netsanitizer.main.edge_failover"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

fn switch_backend(cfg: &Config, backend: Backend) -> Result<(), String> {
    let (tcp, h3, dns) = match backend {
        Backend::Rust => (&cfg.rust_tcp, &cfg.rust_h3, &cfg.rust_dns),
        Backend::Go => (&cfg.go_tcp, &cfg.go_h3, &cfg.go_dns),
    };
    let mut parts = cfg.switch_cmd.split_whitespace();
    let cmd = parts.next().ok_or("empty switch command")?;
    let mut c = Command::new(cmd);
    for p in parts {
        c.arg(p);
    }
    c.arg(backend.as_str())
        .arg(tcp)
        .arg(h3)
        .arg(dns)
        .env("NETSANITIZER_EDGE_BACKEND", backend.as_str())
        .env("NETSANITIZER_EDGE_TCP_PORT", tcp)
        .env("NETSANITIZER_EDGE_H3_PORT", h3)
        .env("NETSANITIZER_EDGE_DNS_PORT", dns);
    let output = c
        .output()
        .map_err(|e| format!("exec {}: {e}", cfg.switch_cmd))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "{} exited {}: {}",
            cfg.switch_cmd,
            output.status,
            stderr.trim()
        ));
    }
    // 切换脚本自己也会写 active 文件；这里再写一次，便于非 nft 后端复用。
    let _ = fs::write("/tmp/netsanitizer-edge-active", backend.as_str());
    Ok(())
}

fn probe_backend(cfg: &Config, b: Backend) -> Health {
    let (health_addr, status_path, dns_port) = match b {
        Backend::Rust => (&cfg.rust_health, &cfg.rust_status, &cfg.rust_dns),
        Backend::Go => (&cfg.go_health, &cfg.go_status, &cfg.go_dns),
    };
    let tcp = probe_tcp(health_addr);
    let age_secs = status_age(status_path);
    let fresh = age_secs.map(|a| a <= cfg.stale_secs).unwrap_or(false);
    // DNS 探针：只在配置了域名时启用，查一个确定存在的域名，验证解析链路真通。
    let dns = if cfg.probe_domain.is_empty() {
        None
    } else {
        Some(dns_probe(&format!("127.0.0.1:{dns_port}"), &cfg.probe_domain))
    };
    Health {
        tcp,
        fresh,
        age_secs,
        dns,
    }
}

fn status_age(path: &str) -> Option<u64> {
    let meta = fs::metadata(path).ok()?;
    let mtime = meta.modified().ok()?;
    let age = SystemTime::now().duration_since(mtime).ok()?;
    Some(age.as_secs())
}

fn probe_tcp(addr: &str) -> bool {
    let Ok(sock) = addr.to_socket_addrs() else {
        return false;
    };
    for sa in sock {
        if TcpStream::connect_timeout(&sa, Duration::from_millis(800)).is_ok() {
            return true;
        }
    }
    false
}

/// 端到端自检：目标端口在听、状态新鲜、DNS 能答、已知阻断域名被拦、已知放行域名可解析。
fn self_check(cfg: &Config, backend: Backend, h: &Health) -> SelfCheck {
    let dns_port = match backend {
        Backend::Rust => &cfg.rust_dns,
        Backend::Go => &cfg.go_dns,
    };
    let tcp_port = match backend {
        Backend::Rust => &cfg.rust_tcp,
        Backend::Go => &cfg.go_tcp,
    };
    let addr = format!("127.0.0.1:{dns_port}");
    let blocked = dns_query(&addr, &cfg.probe_blocked, Duration::from_millis(1500));
    let allowed = dns_query(&addr, &cfg.probe_allowed, Duration::from_millis(1500));
    let blocked_ok = match &blocked {
        Some(r) => r.rcode == 3 || r.answer_ipv4.map(|ip| ip.iter().all(|b| *b == 0)).unwrap_or(true),
        None => false,
    };
    let allowed_ok = match &allowed {
        Some(r) => r.rcode == 0 && r.answer_ipv4.map(|ip| ip.iter().any(|b| *b != 0)).unwrap_or(false),
        None => false,
    };
    let dns = blocked.is_some() || allowed.is_some();
    // nft 必须真的把新连接 tproxy 到目标端口，否则“边缘起来了但流量没进来”。
    let nft_ok = nft_targets_port(tcp_port);
    let note = format!(
        "blocked={}(rcode={:?}) allowed={}(rcode={:?}) nft={}",
        if blocked_ok { "ok" } else { "fail" },
        blocked.as_ref().map(|r| r.rcode),
        if allowed_ok { "ok" } else { "fail" },
        allowed.as_ref().map(|r| r.rcode),
        if nft_ok { "ok" } else { "fail" }
    );
    SelfCheck {
        ts: now_epoch(),
        backend,
        tcp: h.tcp,
        status_fresh: h.fresh,
        dns,
        nft_ok,
        blocked_ok,
        allowed_ok,
        ok: h.tcp && h.fresh && nft_ok && blocked_ok && allowed_ok,
        note,
    }
}

fn nft_targets_port(port: &str) -> bool {
    let out = Command::new("nft")
        .args(["list", "table", "inet", "netsanitizer"])
        .output();
    match out {
        Ok(o) if o.status.success() => {
            let text = String::from_utf8_lossy(&o.stdout);
            let needle = format!("to :{port}");
            text.lines()
                .filter(|l| l.contains("tproxy"))
                .any(|l| l.contains(&needle))
        }
        _ => false,
    }
}

#[derive(Debug, Clone, Copy)]
struct DnsReply {
    rcode: u8,
    answer_ipv4: Option<[u8; 4]>,
}

fn dns_probe(addr: &str, name: &str) -> bool {
    dns_query(addr, name, Duration::from_millis(1500)).is_some()
}

fn dns_query(addr: &str, name: &str, timeout: Duration) -> Option<DnsReply> {
    let query = build_query(0x4242, name)?;
    let sock = UdpSocket::bind("127.0.0.1:0").ok()?;
    sock.set_read_timeout(Some(timeout)).ok()?;
    sock.set_write_timeout(Some(timeout)).ok()?;
    sock.send_to(&query, addr).ok()?;
    let mut buf = [0u8; 1500];
    let (n, _) = sock.recv_from(&mut buf).ok()?;
    parse_reply(0x4242, &buf[..n])
}

fn build_query(id: u16, name: &str) -> Option<Vec<u8>> {
    let mut q = Vec::with_capacity(64);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    q.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    q.extend_from_slice(&0u16.to_be_bytes());
    q.extend_from_slice(&0u16.to_be_bytes());
    q.extend_from_slice(&0u16.to_be_bytes());
    let mut labels = 0;
    for part in name.trim_end_matches('.').split('.') {
        if part.is_empty() || part.len() > 63 {
            return None;
        }
        labels += 1;
        q.push(part.len() as u8);
        q.extend_from_slice(part.as_bytes());
    }
    if labels == 0 {
        return None;
    }
    q.push(0);
    q.extend_from_slice(&1u16.to_be_bytes()); // QTYPE A
    q.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    Some(q)
}

/// 只解析到「rcode + 第一条 A 记录」，足够判定拦截/放行，不引入额外依赖。
fn parse_reply(id: u16, buf: &[u8]) -> Option<DnsReply> {
    if buf.len() < 12 {
        return None;
    }
    let rid = u16::from_be_bytes([buf[0], buf[1]]);
    if rid != id {
        return None;
    }
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    if flags & 0x8000 == 0 {
        return None; // 不是应答
    }
    let rcode = (flags & 0x000f) as u8;
    let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut pos = 12;
    for _ in 0..qd {
        pos = skip_name(buf, pos)?;
        pos += 4; // QTYPE + QCLASS
        if pos > buf.len() {
            return None;
        }
    }
    let mut answer_ipv4 = None;
    for _ in 0..an {
        pos = skip_name(buf, pos)?;
        if pos + 10 > buf.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let rdlen = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > buf.len() {
            return None;
        }
        if rtype == 1 && rdlen == 4 && answer_ipv4.is_none() {
            answer_ipv4 = Some([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]);
        }
        pos += rdlen;
    }
    Some(DnsReply { rcode, answer_ipv4 })
}

fn skip_name(buf: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = *buf.get(pos)? as usize;
        if len == 0 {
            return Some(pos + 1);
        }
        if len & 0xc0 == 0xc0 {
            // 压缩指针：名字结束，指针占 2 字节。
            return Some(pos + 2);
        }
        pos += 1 + len;
        if pos > buf.len() {
            return None;
        }
    }
}

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn write_status(cfg: &Config, status: &SupervisorStatus) -> Result<(), String> {
    let json = serde_json::to_vec_pretty(status).map_err(|e| e.to_string())?;
    let tmp = format!("{}.tmp", cfg.status_path);
    fs::write(&tmp, json).map_err(|e| format!("write {tmp}: {e}"))?;
    fs::rename(&tmp, &cfg.status_path).map_err(|e| format!("rename {}: {e}", cfg.status_path))?;
    Ok(())
}

fn arg(args: &[String], name: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == name)
        .map(|w| w[1].clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_query_encodes_labels() {
        let q = build_query(7, "a.example.com").unwrap();
        assert_eq!(&q[0..2], &[0, 7]);
        assert_eq!(q[12], 1);
        assert_eq!(q[13], b'a');
        assert_eq!(q[14], 7);
        assert_eq!(*q.last().unwrap(), 1); // QCLASS IN 低位
    }

    #[test]
    fn parse_reply_reads_nxdomain() {
        // id=0x4242, flags=0x8183 (QR + RD + RA + rcode 3), qd=1, an=0
        let mut buf = vec![0x42, 0x42, 0x81, 0x83, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        buf.extend_from_slice(&[1, b'a', 7]);
        buf.extend_from_slice(b"example");
        buf.extend_from_slice(&[3]);
        buf.extend_from_slice(b"com");
        buf.push(0);
        buf.extend_from_slice(&[0, 1, 0, 1]);
        let r = parse_reply(0x4242, &buf).unwrap();
        assert_eq!(r.rcode, 3);
        assert!(r.answer_ipv4.is_none());
    }

    #[test]
    fn parse_reply_reads_a_record() {
        let mut buf = vec![0x42, 0x42, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00];
        buf.push(0); // 根名
        buf.extend_from_slice(&[0, 1, 0, 1]);
        buf.extend_from_slice(&[0xc0, 0x0c]);
        buf.extend_from_slice(&[0, 1, 0, 1]);
        buf.extend_from_slice(&[0, 0, 0, 60]);
        buf.extend_from_slice(&[0, 4, 1, 2, 3, 4]);
        let r = parse_reply(0x4242, &buf).unwrap();
        assert_eq!(r.rcode, 0);
        assert_eq!(r.answer_ipv4, Some([1, 2, 3, 4]));
    }

    #[test]
    fn parse_reply_rejects_query_echo() {
        let buf = vec![0x42, 0x42, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        assert!(parse_reply(0x4242, &buf).is_none());
    }

    #[test]
    fn health_requires_fresh_and_tcp() {
        let h = Health { tcp: true, fresh: false, age_secs: Some(40), dns: Some(true) };
        assert!(!h.ok());
        let h2 = Health { tcp: true, fresh: true, age_secs: Some(2), dns: Some(false) };
        assert!(!h2.ok());
        let h3 = Health { tcp: true, fresh: true, age_secs: Some(2), dns: None };
        assert!(h3.ok());
    }
}
