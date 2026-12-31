// netsanitizer-flow（Rust）— P0 独立流量观察引擎。
//
// 只读抓取 br-lan 上与外部通信的 TCP/UDP 包，维护流表并输出与 Go 版兼容的
// latest.json / status.json / closed.jsonl。默认参数与 Go 版一致。

mod flow_core;
mod quicsni;

use flow_core::*;
use std::env;
use std::process;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

struct Args {
    cfg: Config,
    verbose: bool,
}

fn parse_bool(s: &str) -> Option<bool> {
    match s.trim().to_ascii_lowercase().as_str() {
        "" | "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn parse_duration(s: &str) -> Option<Duration> {
    let s = s.trim();
    if s.is_empty() { return None; }
    let mut idx = 0;
    let bytes = s.as_bytes();
    while idx < bytes.len() && (bytes[idx].is_ascii_digit() || bytes[idx] == b'.') { idx += 1; }
    if idx == 0 { return None; }
    let num: f64 = s[..idx].parse().ok()?;
    if !num.is_finite() || num < 0.0 { return None; }
    let unit = s[idx..].trim();
    let secs = match unit {
        "ns" => num / 1e9,
        "us" | "µs" => num / 1e6,
        "ms" => num / 1e3,
        "s" => num,
        "m" => num * 60.0,
        "h" => num * 3600.0,
        _ => return None,
    };
    Some(Duration::from_secs_f64(secs))
}

fn usage() -> ! {
    eprintln!("Usage of netsanitizer-flow:");
    eprintln!("  -iface string\n        capture interface，多个用逗号分隔 (default \"br-lan\")");
    eprintln!("  -interval duration\n        snapshot interval (default 1s)");
    eprintln!("  -tcp-idle duration\n        TCP flow idle timeout (default 3m0s)");
    eprintln!("  -udp-idle duration\n        UDP flow idle timeout (default 30s)");
    eprintln!("  -max-flows int\n        max active flows (default 50000)");
    eprintln!("  -max-output int\n        max flows in latest.json (default 2000)");
    eprintln!("  -out-dir string\n        output directory (default \"/tmp/netsanitizer-flow\")");
    eprintln!("  -quic-sniff\n        observe UDP/443 QUIC Initial SNI");
    eprintln!("  -verbose\n        verbose log");
    process::exit(0);
}

fn parse_args() -> Result<Args, String> {
    let argv: Vec<String> = env::args().collect();
    let mut cfg = Config::default();
    let mut verbose = false;
    let mut i = 1usize;
    while i < argv.len() {
        let raw = &argv[i];
        if raw == "-h" || raw == "--help" || raw == "-help" {
            usage();
        }
        if !raw.starts_with('-') {
            return Err(format!("unexpected argument: {}", raw));
        }
        let body = raw.trim_start_matches('-');
        let (name, eqv) = match body.find('=') {
            Some(p) => (&body[..p], Some(body[p + 1..].to_string())),
            None => (body, None),
        };
        let is_bool = matches!(name, "quic-sniff" | "verbose");
        let val = if is_bool {
            eqv.unwrap_or_else(|| "true".into())
        } else if let Some(v) = eqv {
            v
        } else {
            i += 1;
            if i >= argv.len() { return Err(format!("missing value for -{}", name)); }
            argv[i].clone()
        };
        match name {
            "iface" => cfg.iface = val,
            "interval" => cfg.interval = parse_duration(&val).ok_or_else(|| format!("bad interval {}", val))?,
            "tcp-idle" => cfg.tcp_idle = parse_duration(&val).ok_or_else(|| format!("bad tcp-idle {}", val))?,
            "udp-idle" => cfg.udp_idle = parse_duration(&val).ok_or_else(|| format!("bad udp-idle {}", val))?,
            "max-flows" => cfg.max_flows = val.parse().map_err(|_| format!("bad max-flows {}", val))?,
            "max-output" => cfg.max_output = val.parse().map_err(|_| format!("bad max-output {}", val))?,
            "out-dir" => cfg.out_dir = val,
            "quic-sniff" => cfg.quic_sniff = parse_bool(&val).ok_or_else(|| format!("bad quic-sniff {}", val))?,
            "verbose" => verbose = parse_bool(&val).ok_or_else(|| format!("bad verbose {}", val))?,
            _ => return Err(format!("flag provided but not defined: -{}", name)),
        }
        i += 1;
    }
    Ok(Args { cfg, verbose })
}

fn install_signals() {
    unsafe {
        libc::signal(libc::SIGINT, on_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGTERM, on_signal as *const () as libc::sighandler_t);
    }
}

fn run(cfg: &Config, verbose: bool) -> Result<(), String> {
    let writer = Writer::new(&cfg.out_dir)?;
    let table = Arc::new(Mutex::new(Table::new(cfg)));
    let stats = Arc::new(Stats::default());
    let sniffer = if cfg.quic_sniff {
        Some(Arc::new(Mutex::new(quicsni::Sniffer::new(&cfg.out_dir)?)))
    } else {
        None
    };

    let mut handles = Vec::new();
    for raw in cfg.iface.split(',') {
        let iface = raw.trim();
        if iface.is_empty() { continue; }
        let cap = open_capture(iface)?;
        if verbose { eprintln!("[netsanitizer-flow] capture iface={}", iface); }
        handles.push((iface.to_string(), cap));
    }

    let mut joins = Vec::new();
    for (_name, cap) in handles {
        let table = Arc::clone(&table);
        let stats = Arc::clone(&stats);
        let sniffer = sniffer.clone();
        let sniff = cfg.quic_sniff;
        joins.push(thread::spawn(move || {
            cap.run(table, stats, &STOP, sniffer, sniff);
        }));
    }

    let started_wall = SystemTime::now();
    let started = Instant::now();
    let mut last_tick = started;
    let interval = if cfg.interval.is_zero() { Duration::from_secs(1) } else { cfg.interval };
    let mut closed_flows: u64 = 0;
    let mut snapshots: u64 = 0;

    loop {
        if STOP.load(Ordering::SeqCst) { break; }
        let next = last_tick + interval;
        let now = Instant::now();
        if now < next { thread::sleep(next - now); }
        if STOP.load(Ordering::SeqCst) { break; }
        last_tick = next;

        let closed = table.lock().map(|mut t| t.expire(Instant::now())).unwrap_or_else(|_| Vec::new());
        if let Err(e) = writer.append_closed(&closed) { eprintln!("[netsanitizer-flow] write closed: {}", e); }
        closed_flows += closed.len() as u64;

        if let Some(sn) = &sniffer {
            if let Ok(mut s) = sn.lock() {
                let _ = s.flush(SystemTime::now());
            }
        }

        let (total, recs, at) = table.lock()
            .map(|t| t.snapshot(cfg.max_output))
            .unwrap_or_else(|_| (0, Vec::new(), SystemTime::now()));
        snapshots += 1;
        let mut st = Status {
            started_at: format_rfc3339(started_wall),
            updated_at: format_rfc3339(at),
            iface: cfg.iface.clone(),
            uptime_sec: started.elapsed().as_secs() as i64,
            packets: stats.packets.load(Ordering::Relaxed),
            bytes: stats.bytes.load(Ordering::Relaxed),
            parse_errors: stats.parse_errors.load(Ordering::Relaxed),
            dropped: stats.dropped.load(Ordering::Relaxed),
            active_flows: total,
            closed_flows,
            snapshots,
            last_snapshot: format_rfc3339(at),
            quic_sni: None,
        };
        if let Some(sn) = &sniffer {
            if let Ok(s) = sn.lock() { st.quic_sni = Some(s.status()); }
        }
        let snap = Snapshot {
            generated_at: format_rfc3339(at),
            total_flows: total,
            shown: recs.len(),
            flows: recs,
        };
        if let Err(e) = writer.write_snapshot(&snap, &st) { eprintln!("[netsanitizer-flow] write snapshot: {}", e); }
        eprintln!("[netsanitizer-flow] snapshot flows={} shown={} packets={}", total, snap.shown, st.packets);
    }

    for j in joins { let _ = j.join(); }
    Ok(())
}

fn main() {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => { eprintln!("[netsanitizer-flow] {}", e); process::exit(2); }
    };
    install_signals();
    if args.verbose {
        eprintln!("[netsanitizer-flow] P0 observer starting iface={} out={}", args.cfg.iface, args.cfg.out_dir);
    }
    if let Err(e) = run(&args.cfg, args.verbose) {
        eprintln!("[netsanitizer-flow] {}", e);
        process::exit(1);
    }
    eprintln!("netsanitizer-flow stopped");
}
