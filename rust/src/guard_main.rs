// netsanitizer-guard 命令行入口。
//
// export: 从 /etc/netsanitizer/rules.d 提取可安全用于 TCP/SNI 层的域名
// run:    shadow 默认只写 would_block；enforce 才写 nft 五元组

mod guard;

use guard::{export_rules, Guard, GuardConfig, GuardMode};
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

fn usage() {
    eprintln!(
        "netsanitizer-guard {}\n\
         usage:\n\
           netsanitizer-guard export --rules <rules.d> --out <domains.txt>\n\
           netsanitizer-guard run --feed <domains.txt> [--mode shadow|enforce]\n\
                           [--iface br-lan] [--log ...] [--status ...]\n\
                           [--max-flows 50000] [--pcap file.pcap]\n\
                           [--nft-bin /usr/sbin/nft] [--nft-table netsanitizer_guard]\n\
                           [--nft-set block_flow] [--nft-timeout 15]\n\
         \n\
         shadow: only would_block JSONL, no nftables changes.\n\
         enforce: require an existing nft table/set; adds exact 5-tuples with timeout.",
        env!("CARGO_PKG_VERSION")
    );
}

fn take_arg(args: &[String], key: &str) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == key {
            return args.get(i + 1).cloned();
        }
        i += 1;
    }
    None
}

fn main() -> ExitCode {
    match real_main() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("fatal: {e}");
            ExitCode::FAILURE
        }
    }
}

fn real_main() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("");
    match cmd {
        "export" => {
            let rules = take_arg(&args, "--rules").unwrap_or_else(|| "/etc/netsanitizer/rules.d".to_string());
            let out = take_arg(&args, "--out").unwrap_or_else(|| "/tmp/netsanitizer-guard/domains.txt".to_string());
            let stats = export_rules(&PathBuf::from(rules), &PathBuf::from(&out))?;
            println!(
                "guard-export: block={} allow={} skipped={} out={}",
                stats.block, stats.allow, stats.skipped, out
            );
            Ok(())
        }
        "run" => {
            let feed = take_arg(&args, "--feed").ok_or_else(|| {
                "run requires --feed (run export first)".to_string()
            })?;
            let mut cfg = GuardConfig::default();
            cfg.feed = PathBuf::from(feed);
            if let Some(v) = take_arg(&args, "--iface") {
                cfg.iface = v;
            }
            if let Some(v) = take_arg(&args, "--log") {
                cfg.log = PathBuf::from(v);
            }
            if let Some(v) = take_arg(&args, "--status") {
                cfg.status = PathBuf::from(v);
            }
            if let Some(v) = take_arg(&args, "--max-flows") {
                cfg.max_flows = v.parse::<usize>().map_err(|_| "invalid --max-flows".to_string())?;
            }
            if let Some(v) = take_arg(&args, "--pcap") {
                cfg.pcap = Some(PathBuf::from(v));
            }
            if let Some(v) = take_arg(&args, "--mode") {
                cfg.mode = match v.as_str() {
                    "shadow" => GuardMode::Shadow,
                    "enforce" => GuardMode::Enforce,
                    _ => return Err("invalid --mode (shadow|enforce)".to_string()),
                };
            }
            if let Some(v) = take_arg(&args, "--nft-bin") {
                cfg.nft_bin = v;
            }
            if let Some(v) = take_arg(&args, "--nft-table") {
                cfg.nft_table = v;
            }
            if let Some(v) = take_arg(&args, "--nft-set") {
                cfg.nft_set = v;
            }
            if let Some(v) = take_arg(&args, "--nft-timeout") {
                cfg.nft_timeout_s = v
                    .parse::<u64>()
                    .map_err(|_| "invalid --nft-timeout".to_string())?;
            }
            eprintln!(
                "netsanitizer-guard {}: iface={} feed={} log={} nft={}:{}:{}",
                cfg.mode.as_str(),
                cfg.iface,
                cfg.feed.display(),
                cfg.log.display(),
                cfg.nft_table,
                cfg.nft_set,
                cfg.nft_timeout_s
            );
            let g = Guard::new(&cfg)?;
            g.run(&cfg)
        }
        _ => {
            usage();
            Err("missing or unknown command".to_string())
        }
    }
}
