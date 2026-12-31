//! `netsanitizerd-rs` 控制面骨架：配置、规则计数、CA 指纹与状态文件。
//!
//! 本阶段刻意不绑定 18080/18443/15353，避免与线上 Go 边缘抢占端口。
//! 后续阶段把 listeners 接入同一进程，CLI 与状态字段保持不变。

mod edge_config;
mod edge_status;

use netsanitizer_engine::RuleSet;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("netsanitizerd-rs: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let config = arg(&args, "--config").unwrap_or_else(|| "/etc/config/netsanitizer".to_string());
    let cfg = edge_config::Config::load(&config).map_err(|e| format!("load {config}: {e}"))?;

    if args.iter().any(|a| a == "--print-config") {
        println!(
            "{}",
            serde_json::to_string_pretty(&cfg.to_json()).map_err(|e| e.to_string())?
        );
        return Ok(());
    }

    let rules_dir = arg(&args, "--rules").unwrap_or_else(|| "/etc/netsanitizer/rules.d".to_string());
    let (rules, net_rules, css_rules) = load_rules(&rules_dir);
    let ca_dir = cfg.ca_dir();
    let ca_cert = Path::new(&ca_dir).join("ca.crt");
    let ca_fingerprint = edge_status::sha256_file(&ca_cert);

    if args.iter().any(|a| a == "--rules-stats") {
        let mut rs = RuleSet::new();
        if Path::new(&rules_dir).is_dir() {
            rs.load_dir(Path::new(&rules_dir))
                .map_err(|e| format!("load rules {rules_dir}: {e}"))?;
        }
        rs.finalize();
        let (block, allow, rules_len, net_count) = rs.index_counts();
        println!(
            "{}",
            serde_json::json!({
                "block_domains": block,
                "allow_domains": allow,
                "rules": rules_len,
                "net_rules": net_count,
            })
        );
        return Ok(());
    }

    if let Some(url) = arg(&args, "--probe-url") {
        let mut rs = RuleSet::new();
        if Path::new(&rules_dir).is_dir() {
            rs.load_dir(Path::new(&rules_dir))
                .map_err(|e| format!("load rules {rules_dir}: {e}"))?;
        }
        rs.finalize();
        let host = url
            .split("://")
            .nth(1)
            .unwrap_or(&url)
            .split('/')
            .next()
            .unwrap_or(&url);
        let m = rs.match_request(host, &url, "", "", "GET");
        println!(
            "{}",
            serde_json::json!({
                "url": url,
                "host": host,
                "block": m.block,
                "rule": m.rule,
                "engine": "rust-edge",
                "redirect": m.redirect,
            })
        );
        return Ok(());
    }

    let status_path = arg(&args, "--status").unwrap_or_else(|| cfg.status_path());
    let instance = arg(&args, "--instance")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    let instances = cfg.instances();

    let status = edge_status::Status {
        version: env!("CARGO_PKG_VERSION").to_string(),
        engine: "rust-edge",
        started_at: edge_status::now_epoch(),
        uptime: "0s".to_string(),
        instance,
        instances,
        listen: cfg.listen(),
        dns_listen: cfg.dns_listen(),
        decrypt_mode: cfg.decrypt_mode(),
        ech_mode: cfg.ech_mode(),
        quic_mode: cfg.quic_mode(),
        dns_mode: cfg.dns_mode(),
        ca_fingerprint,
        ca_dir,
        rules,
        net_rules,
        css_rules,
        counters: Default::default(),
        hls_filter: cfg.get_bool("hls_filter", true),
        hls_skip_live: cfg.get_bool("hls_skip_live", true),
        ..Default::default()
    };

    if args.iter().any(|a| a == "--status-once") {
        edge_status::write_atomic(&status_path, &status)
            .map_err(|e| format!("write {status_path}: {e}"))?;
        println!("{status_path}");
        return Ok(());
    }

    // `--status-loop` 仅用于影子阶段：周期性刷新状态，不接流量。
    if args.iter().any(|a| a == "--status-loop") {
        let started = status.started_at;
        loop {
            let uptime = edge_status::now_epoch().saturating_sub(started);
            let mut s = edge_status::Status { ..status_clone(&status) };
            s.uptime = format!("{uptime}s");
            edge_status::write_atomic(&status_path, &s)
                .map_err(|e| format!("write {status_path}: {e}"))?;
            std::thread::sleep(Duration::from_secs(2));
        }
    }

    println!(
        "netsanitizerd-rs {} scaffold: rules={} net={} css={} config={}",
        env!("CARGO_PKG_VERSION"),
        rules,
        net_rules,
        css_rules,
        config
    );
    Ok(())
}

fn status_clone(s: &edge_status::Status) -> edge_status::Status {
    edge_status::Status {
        version: s.version.clone(),
        engine: s.engine,
        started_at: s.started_at,
        uptime: s.uptime.clone(),
        instance: s.instance,
        instances: s.instances,
        listen: s.listen.clone(),
        dns_listen: s.dns_listen.clone(),
        decrypt_mode: s.decrypt_mode.clone(),
        ech_mode: s.ech_mode.clone(),
        quic_mode: s.quic_mode.clone(),
        dns_mode: s.dns_mode.clone(),
        ca_fingerprint: s.ca_fingerprint.clone(),
        ca_dir: s.ca_dir.clone(),
        rules: s.rules,
        net_rules: s.net_rules,
        css_rules: s.css_rules,
        counters: s.counters.clone(),
        hls_filter: s.hls_filter,
        hls_skip_live: s.hls_skip_live,
        ..Default::default()
    }
}

fn load_rules(dir: &str) -> (usize, usize, usize) {
    let mut rs = RuleSet::new();
    if Path::new(dir).is_dir() {
        if let Err(e) = rs.load_dir(Path::new(dir)) {
            eprintln!("netsanitizerd-rs: load rules {dir}: {e}");
        }
    } else {
        eprintln!("netsanitizerd-rs: rules dir missing: {dir}");
    }
    rs.finalize();
    (rs.rule_count(), rs.block_count(), rs.extended_count())
}

fn arg(args: &[String], name: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == name)
        .map(|w| w[1].clone())
}
