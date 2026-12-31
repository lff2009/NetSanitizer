// netsanitizer-guard: 第一版 shadow 采集器。
//
// 目标（Phase 1）：
//   * 只读抓包，不改任何流量；
//   * 从 TLS ClientHello 提取 SNI；
//   * 用 netsanitizer-guard export 生成的域名 feed 做后缀匹配；
//   * 命中后写 would_block JSONL，供后续误报评估和 nft enforce 使用。
//
// 第一版只做 IPv4 + TCP 80/443 + 明文 SNI；ECH/QUIC 连接直接跳过。
// 这不是 MITM，也不解析 HTTP。

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const FEED_HEADER: &str = "# netsanitizer-guard feed v1";
const MAX_SNI_BUF: usize = 4096;
const DEFAULT_MAX_FLOWS: usize = 50_000;
const DEFAULT_NFT_TIMEOUT_S: u64 = 15;
const NFT_FLUSH_INTERVAL: Duration = Duration::from_millis(350);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardMode {
    Shadow,
    Enforce,
}

impl GuardMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Shadow => "shadow",
            Self::Enforce => "enforce",
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct ExportStats {
    pub block: usize,
    pub allow: usize,
    pub skipped: usize,
}

#[derive(Debug, Clone)]
pub struct GuardConfig {
    pub feed: PathBuf,
    pub iface: String,
    pub log: PathBuf,
    pub status: PathBuf,
    pub max_flows: usize,
    pub pcap: Option<PathBuf>,
    pub mode: GuardMode,
    pub nft_bin: String,
    pub nft_table: String,
    pub nft_set: String,
    pub nft_timeout_s: u64,
}

impl Default for GuardConfig {
    fn default() -> Self {
        Self {
            feed: PathBuf::from("/tmp/netsanitizer-guard/domains.txt"),
            iface: "br-lan".to_string(),
            log: PathBuf::from("/tmp/netsanitizer-guard/shadow.jsonl"),
            status: PathBuf::from("/tmp/netsanitizer-guard/status.json"),
            max_flows: DEFAULT_MAX_FLOWS,
            pcap: None,
            mode: GuardMode::Shadow,
            nft_bin: "/usr/sbin/nft".to_string(),
            nft_table: "netsanitizer_guard".to_string(),
            nft_set: "block_flow".to_string(),
            nft_timeout_s: DEFAULT_NFT_TIMEOUT_S,
        }
    }
}

/// 把 rules.d 里可安全用于 TCP/SNI 层的域名规则导出成简单 feed。
/// 带 $ 修饰符、路径、正则、通配符、元素隐藏的规则全部跳过，
/// 避免在没有请求上下文时误杀。
pub fn export_rules(rules_dir: &Path, out: &Path) -> Result<ExportStats, String> {
    let mut blocks = HashSet::new();
    let mut allows = HashSet::new();
    let mut stats = ExportStats::default();

    let rd = fs::read_dir(rules_dir)
        .map_err(|e| format!("read rules dir {}: {e}", rules_dir.display()))?;
    for entry in rd {
        let entry = entry.map_err(|e| format!("read rules entry: {e}"))?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
        if !matches!(ext.to_ascii_lowercase().as_str(), "txt" | "list" | "rules") {
            continue;
        }
        let content = match fs::read_to_string(&path) {
            Ok(v) => v,
            Err(_) => continue,
        };
        for line in content.lines() {
            stats.skipped += 1;
            let Some((allow, domain)) = parse_domain_line(line) else {
                continue;
            };
            stats.skipped -= 1;
            if allow {
                allows.insert(domain);
            } else {
                blocks.insert(domain);
            }
        }
    }

    // allow 优先；同一个域名同时出现 block/allow 时不能阻断。
    for d in &allows {
        blocks.remove(d);
    }
    stats.block = blocks.len();
    stats.allow = allows.len();

    if let Some(parent) = out.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    let mut f = File::create(out).map_err(|e| format!("create {}: {e}", out.display()))?;
    writeln!(f, "{FEED_HEADER}").map_err(|e| e.to_string())?;
    let mut block: Vec<_> = blocks.into_iter().collect();
    block.sort();
    for d in block {
        writeln!(f, "block\t{d}").map_err(|e| e.to_string())?;
    }
    let mut allow: Vec<_> = allows.into_iter().collect();
    allow.sort();
    for d in allow {
        writeln!(f, "allow\t{d}").map_err(|e| e.to_string())?;
    }
    f.flush().map_err(|e| e.to_string())?;
    Ok(stats)
}

/// 解析一条纯域名规则。只接受：
///   ||domain^
///   @@||domain^
///   0.0.0.0 domain / 127.0.0.1 domain
/// 其它一律 None。
fn parse_domain_line(raw: &str) -> Option<(bool, String)> {
    let line = raw.trim();
    if line.is_empty() || line.starts_with('!') || line.starts_with('[') || line.starts_with('#') {
        return None;
    }
    // cosmetic / scriptlet / regex / URL 规则不进入 guard
    if line.contains("##") || line.contains("#?#") || line.contains("#$#") || line.contains("#%#") {
        return None;
    }
    if line.starts_with('/') || line.starts_with('|') && !line.starts_with("||") {
        return None;
    }

    let (allow, rest) = if let Some(v) = line.strip_prefix("@@") {
        (true, v)
    } else {
        (false, line)
    };

    let domain = if let Some(v) = rest.strip_prefix("||") {
        // 带 $ 修饰符、路径、通配符的规则无法在 SNI 层安全判定
        if v.contains('$') || v.contains('/') || v.contains('*') {
            return None;
        }
        let d = v.split('^').next().unwrap_or(v).trim();
        d.to_ascii_lowercase()
    } else {
        // hosts 格式
        let mut it = rest.split_whitespace();
        let ip = it.next()?;
        let host = it.next()?;
        if it.next().is_some() {
            return None;
        }
        if !matches!(ip, "0.0.0.0" | "127.0.0.1" | "::" ) {
            return None;
        }
        host.to_ascii_lowercase()
    };

    if !is_domain(&domain) {
        return None;
    }
    Some((allow, domain))
}

fn is_domain(s: &str) -> bool {
    if s.len() < 3 || s.len() > 253 || s.starts_with('.') || s.ends_with('.') {
        return false;
    }
    let labels: Vec<&str> = s.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    labels.iter().all(|l| {
        !l.is_empty()
            && l.len() <= 63
            && l.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

#[derive(Debug, Default)]
pub struct Matcher {
    block: HashSet<String>,
    allow: HashSet<String>,
}

impl Matcher {
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = fs::read_to_string(path).map_err(|e| format!("read feed {}: {e}", path.display()))?;
        let mut m = Self::default();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((kind, domain)) = line.split_once('\t') else {
                continue;
            };
            match kind {
                "block" => {
                    m.block.insert(domain.to_ascii_lowercase());
                }
                "allow" => {
                    m.allow.insert(domain.to_ascii_lowercase());
                }
                _ => {}
            }
        }
        Ok(m)
    }

    /// 返回命中的 block 域名（用于日志）；allow 优先。
    pub fn matched(&self, sni: &str) -> Option<String> {
        let host = sni.trim_end_matches('.').to_ascii_lowercase();
        let labels: Vec<&str> = host.split('.').collect();
        for i in 0..labels.len() {
            let suffix = labels[i..].join(".");
            if self.allow.contains(&suffix) {
                return None;
            }
        }
        for i in 0..labels.len() {
            let suffix = labels[i..].join(".");
            if self.block.contains(&suffix) {
                return Some(suffix);
            }
        }
        None
    }
}

#[derive(Debug)]
struct NftController {
    bin: String,
    table: String,
    set: String,
    timeout_s: u64,
    pending: HashSet<FlowKey>,
    last_flush: Instant,
}

impl NftController {
    fn new(bin: String, table: String, set: String, timeout_s: u64) -> Result<Self, String> {
        validate_ident("nft_table", &table)?;
        validate_ident("nft_set", &set)?;
        if !(1..=300).contains(&timeout_s) {
            return Err("nft_timeout must be in 1..=300 seconds".to_string());
        }
        let ctl = Self {
            bin,
            table,
            set,
            timeout_s,
            pending: HashSet::new(),
            last_flush: Instant::now(),
        };
        ctl.check_table()?;
        Ok(ctl)
    }

    fn check_table(&self) -> Result<(), String> {
        let out = Command::new(&self.bin)
            .args(["list", "table", "inet", &self.table])
            .output()
            .map_err(|e| format!("run {}: {e}", self.bin))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            return Err(format!(
                "nft table inet {} not usable: {}",
                self.table,
                err.trim()
            ));
        }
        Ok(())
    }

    fn pending_len(&self) -> usize {
        self.pending.len()
    }

    fn queue(&mut self, key: FlowKey) -> bool {
        self.pending.insert(key)
    }

    fn due(&self) -> bool {
        !self.pending.is_empty() && self.last_flush.elapsed() >= NFT_FLUSH_INTERVAL
    }

    fn flush(&mut self) -> Result<usize, String> {
        if self.pending.is_empty() {
            return Ok(0);
        }
        let batch: Vec<FlowKey> = self.pending.iter().copied().take(64).collect();
        for key in &batch {
            self.pending.remove(key);
        }
        self.last_flush = Instant::now();

        let mut script = String::with_capacity(batch.len() * 96);
        for key in &batch {
            script.push_str(&nft_add_element_line(
                &self.table,
                &self.set,
                key,
                self.timeout_s,
            ));
        }

        let mut child = Command::new(&self.bin)
            .arg("-f")
            .arg("-")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn {}: {e}", self.bin))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(script.as_bytes())
                .map_err(|e| format!("write nft stdin: {e}"))?;
        }
        let out = child
            .wait_with_output()
            .map_err(|e| format!("wait nft: {e}"))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            return Err(format!("nft add element failed: {}", err.trim()));
        }
        Ok(batch.len())
    }
}

fn validate_ident(name: &str, value: &str) -> Result<(), String> {
    if value.is_empty()
        || value.len() > 32
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(format!("invalid {name}: {value:?}"));
    }
    Ok(())
}

fn nft_add_element_line(table: &str, set: &str, key: &FlowKey, timeout_s: u64) -> String {
    format!(
        "add element inet {} {} {{ {} . {} . {} . {} timeout {}s }}\n",
        table,
        set,
        key.client_ip,
        key.client_port,
        key.server_ip,
        key.server_port,
        timeout_s
    )
}

#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq)]
struct FlowKey {
    client_ip: Ipv4Addr,
    client_port: u16,
    server_ip: Ipv4Addr,
    server_port: u16,
}

#[derive(Debug)]
struct FlowState {
    last: Instant,
    checked: bool,
    buf: Vec<u8>,
}

#[derive(Debug, Default)]
struct Counters {
    packets: u64,
    tcp_packets: u64,
    client_hellos: u64,
    sni_found: u64,
    would_block: u64,
    enforced_queued: u64,
    enforced_applied: u64,
    nft_errors: u64,
    parse_errors: u64,
    flows_evicted: u64,
}

pub struct Guard {
    matcher: Matcher,
    max_flows: usize,
    flows: HashMap<FlowKey, FlowState>,
    counters: Counters,
    log: File,
    status: PathBuf,
    started: Instant,
    last_status: Instant,
    mode: GuardMode,
    nft: Option<NftController>,
    nft_failed: bool,
}

impl Guard {
    pub fn new(cfg: &GuardConfig) -> Result<Self, String> {
        let matcher = Matcher::load(&cfg.feed)?;
        if let Some(parent) = cfg.log.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
        }
        let log = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&cfg.log)
            .map_err(|e| format!("open log {}: {e}", cfg.log.display()))?;
        let nft = if cfg.mode == GuardMode::Enforce {
            Some(NftController::new(
                cfg.nft_bin.clone(),
                cfg.nft_table.clone(),
                cfg.nft_set.clone(),
                cfg.nft_timeout_s,
            )?)
        } else {
            None
        };
        Ok(Self {
            matcher,
            max_flows: cfg.max_flows.max(1024),
            flows: HashMap::new(),
            counters: Counters::default(),
            log,
            status: cfg.status.clone(),
            started: Instant::now(),
            last_status: Instant::now(),
            mode: cfg.mode,
            nft,
            nft_failed: false,
        })
    }

    fn process_frame(&mut self, frame: &[u8]) {
        self.counters.packets += 1;
        let Some(pkt) = parse_ipv4_tcp(frame) else {
            return;
        };
        self.counters.tcp_packets += 1;

        let (key, to_server, seq, flags, payload) = pkt;
        let now = Instant::now();
        if self.flows.len() >= self.max_flows {
            self.evict(now);
        }
        let state = self.flows.entry(key).or_insert_with(|| FlowState {
            last: now,
            checked: false,
            buf: Vec::new(),
        });
        state.last = now;

        if to_server && !state.checked {
            if flags & 0x02 != 0 && flags & 0x10 == 0 {
                // SYN：新流
                state.buf.clear();
                state.checked = false;
            }
            if !payload.is_empty() {
                if state.buf.len() + payload.len() <= MAX_SNI_BUF {
                    state.buf.extend_from_slice(payload);
                } else {
                    state.checked = true;
                }
                match parse_client_hello(&state.buf) {
                    TlsResult::Sni(sni) => {
                        self.counters.client_hellos += 1;
                        self.counters.sni_found += 1;
                        state.checked = true;
                        self.note_match(&key, &sni);
                    }
                    TlsResult::NoSni => {
                        state.checked = true;
                    }
                    TlsResult::NeedMore => {}
                }
            }
        } else if !to_server && flags & 0x02 != 0 {
            // SYN-ACK 只用于后续 raw RST 版本；五元组 nft 版本不做动作
            let _ = seq;
        }
        self.maybe_flush();
        self.maybe_status();
    }

    fn note_match(&mut self, key: &FlowKey, sni: &str) {
        let Some(rule) = self.matcher.matched(sni) else {
            return;
        };
        let enforce_active = self.mode == GuardMode::Enforce && self.nft.is_some() && !self.nft_failed;
        let mut queued = false;
        if enforce_active {
            if let Some(nft) = self.nft.as_mut() {
                queued = nft.queue(*key);
                if queued {
                    self.counters.enforced_queued += 1;
                }
            }
        }
        if !queued {
            self.counters.would_block += 1;
        }
        let ts = unix_ms();
        let action = if queued { "block" } else { "would_block" };
        let nft_state = if queued {
            "queued"
        } else if enforce_active {
            "already_queued"
        } else if self.nft_failed {
            "error_fallback_shadow"
        } else {
            "shadow"
        };
        let line = serde_json::json!({
            "ts": ts,
            "client": key.client_ip.to_string(),
            "client_port": key.client_port,
            "server": key.server_ip.to_string(),
            "server_port": key.server_port,
            "sni": sni,
            "rule": rule,
            "action": action,
            "mode": self.mode.as_str(),
            "nft": nft_state
        });
        let _ = writeln!(self.log, "{}", line);
        let _ = self.log.flush();
    }

    fn maybe_flush(&mut self) {
        if self.nft_failed {
            return;
        }
        let due = self.nft.as_ref().map(|n| n.due()).unwrap_or(false);
        if !due {
            return;
        }
        let result = self.nft.as_mut().map(|n| n.flush());
        match result {
            Some(Ok(n)) => {
                self.counters.enforced_applied += n as u64;
            }
            Some(Err(e)) => {
                self.nft_failed = true;
                self.counters.nft_errors += 1;
                let _ = writeln!(
                    self.log,
                    "{}",
                    serde_json::json!({
                        "ts": unix_ms(),
                        "action": "nft_error",
                        "mode": self.mode.as_str(),
                        "error": e
                    })
                );
                let _ = self.log.flush();
            }
            None => {}
        }
    }

    fn evict(&mut self, now: Instant) {
        let before = self.flows.len();
        self.flows
            .retain(|_, v| now.duration_since(v.last) < Duration::from_secs(180));
        if self.flows.len() >= self.max_flows {
            // 仍然超限时只做一次粗略清理：删除最老的一半。
            let mut items: Vec<(FlowKey, Instant)> =
                self.flows.iter().map(|(k, v)| (*k, v.last)).collect();
            items.sort_by_key(|(_, t)| *t);
            for (k, _) in items.into_iter().take(self.flows.len() / 2) {
                self.flows.remove(&k);
            }
        }
        self.counters.flows_evicted += (before - self.flows.len()) as u64;
    }

    fn maybe_status(&mut self) {
        if self.last_status.elapsed() < Duration::from_secs(5) {
            return;
        }
        self.last_status = Instant::now();
        let status = serde_json::json!({
            "mode": self.mode.as_str(),
            "enforce_active": self.mode == GuardMode::Enforce && self.nft.is_some() && !self.nft_failed,
            "nft_pending": self.nft.as_ref().map(|n| n.pending_len()).unwrap_or(0),
            "uptime_s": self.started.elapsed().as_secs(),
            "flows": self.flows.len(),
            "max_flows": self.max_flows,
            "block_domains": self.matcher.block.len(),
            "allow_domains": self.matcher.allow.len(),
            "packets": self.counters.packets,
            "tcp_packets": self.counters.tcp_packets,
            "client_hellos": self.counters.client_hellos,
            "sni_found": self.counters.sni_found,
            "would_block": self.counters.would_block,
            "enforced_queued": self.counters.enforced_queued,
            "enforced_applied": self.counters.enforced_applied,
            "nft_errors": self.counters.nft_errors,
            "parse_errors": self.counters.parse_errors,
            "flows_evicted": self.counters.flows_evicted,
        });
        if let Some(parent) = self.status.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::write(&self.status, status.to_string());
    }

    pub fn run(mut self, cfg: &GuardConfig) -> Result<(), String> {
        if let Some(pcap) = &cfg.pcap {
            return self.run_pcap(pcap);
        }
        #[cfg(target_os = "linux")]
        {
            self.run_live(&cfg.iface)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = &cfg.iface;
            Err("live capture is only supported on Linux; use --pcap for replay".to_string())
        }
    }

    fn run_pcap(&mut self, path: &Path) -> Result<(), String> {
        let mut f = File::open(path).map_err(|e| format!("open pcap {}: {e}", path.display()))?;
        let mut hdr = [0u8; 24];
        f.read_exact(&mut hdr).map_err(|e| format!("read pcap header: {e}"))?;
        let magic = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        let le = match magic {
            0xa1b2c3d4 | 0xa1b23c4d => true,
            0xd4c3b2a1 | 0x4d3cb2a1 => false,
            _ => return Err(format!("unsupported pcap magic 0x{magic:08x}")),
        };
        loop {
            let mut rh = [0u8; 16];
            match f.read_exact(&mut rh) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(format!("read pcap record: {e}")),
            }
            let incl = if le {
                u32::from_le_bytes([rh[8], rh[9], rh[10], rh[11]])
            } else {
                u32::from_be_bytes([rh[8], rh[9], rh[10], rh[11]])
            } as usize;
            if incl == 0 || incl > 262_144 {
                return Err(format!("invalid pcap record length {incl}"));
            }
            let mut data = vec![0u8; incl];
            f.read_exact(&mut data).map_err(|e| format!("read pcap data: {e}"))?;
            self.process_frame(&data);
        }
        self.maybe_status();
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn run_live(&mut self, iface: &str) -> Result<(), String> {
        use std::ffi::CString;
        use std::ptr;

        let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, libc::ETH_P_ALL.to_be() as i32) };
        if fd < 0 {
            return Err(format!("socket(AF_PACKET): {}", io::Error::last_os_error()));
        }
        let c_iface = CString::new(iface).map_err(|_| "iface contains NUL".to_string())?;
        let ifindex = unsafe { libc::if_nametoindex(c_iface.as_ptr()) };
        if ifindex == 0 {
            unsafe { libc::close(fd) };
            return Err(format!("if_nametoindex({iface}): {}", io::Error::last_os_error()));
        }
        let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        sll.sll_family = libc::AF_PACKET as u16;
        sll.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
        sll.sll_ifindex = ifindex as i32;
        let rc = unsafe {
            libc::bind(
                fd,
                &sll as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_ll>() as u32,
            )
        };
        if rc < 0 {
            unsafe { libc::close(fd) };
            return Err(format!("bind({iface}): {}", io::Error::last_os_error()));
        }
        let rcvbuf: libc::c_int = 8 * 1024 * 1024;
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                &rcvbuf as *const _ as *const libc::c_void,
                std::mem::size_of_val(&rcvbuf) as u32,
            );
        }
        let tv = libc::timeval { tv_sec: 1, tv_usec: 0 };
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &tv as *const _ as *const libc::c_void,
                std::mem::size_of_val(&tv) as u32,
            );
        }
        attach_ipv4_tcp_filter(fd)?;
        let mut buf = vec![0u8; 262_144];
        loop {
            let n = unsafe {
                libc::recvfrom(
                    fd,
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                    0,
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            };
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) {
                    self.maybe_flush();
                    self.maybe_status();
                    continue;
                }
                unsafe { libc::close(fd) };
                return Err(format!("recvfrom: {e}"));
            }
            if n > 0 {
                self.process_frame(&buf[..n as usize]);
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn attach_ipv4_tcp_filter(fd: std::os::unix::io::RawFd) -> Result<(), String> {
    use std::mem;

    const BPF_LD: u16 = 0x00;
    const BPF_H: u16 = 0x08;
    const BPF_B: u16 = 0x10;
    const BPF_ABS: u16 = 0x20;
    const BPF_JMP: u16 = 0x05;
    const BPF_JEQ: u16 = 0x10;
    const BPF_K: u16 = 0x00;
    const BPF_RET: u16 = 0x06;

    // 只收 IPv4 TCP 且源/目的端口为 80 或 443 的帧。
    // 偏移：EtherType 12，IP proto 23，TCP dst 36，TCP src 34。
    let ins = [
        libc::sock_filter { code: BPF_LD | BPF_H | BPF_ABS, jt: 0, jf: 0, k: 12 },
        libc::sock_filter { code: BPF_JMP | BPF_JEQ | BPF_K, jt: 1, jf: 0, k: 0x0800 },
        libc::sock_filter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: 0 },
        libc::sock_filter { code: BPF_LD | BPF_B | BPF_ABS, jt: 0, jf: 0, k: 23 },
        libc::sock_filter { code: BPF_JMP | BPF_JEQ | BPF_K, jt: 1, jf: 0, k: 6 },
        libc::sock_filter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: 0 },
        libc::sock_filter { code: BPF_LD | BPF_H | BPF_ABS, jt: 0, jf: 0, k: 36 },
        libc::sock_filter { code: BPF_JMP | BPF_JEQ | BPF_K, jt: 4, jf: 0, k: 443 },
        libc::sock_filter { code: BPF_JMP | BPF_JEQ | BPF_K, jt: 3, jf: 0, k: 80 },
        libc::sock_filter { code: BPF_LD | BPF_H | BPF_ABS, jt: 0, jf: 0, k: 34 },
        libc::sock_filter { code: BPF_JMP | BPF_JEQ | BPF_K, jt: 1, jf: 0, k: 443 },
        libc::sock_filter { code: BPF_JMP | BPF_JEQ | BPF_K, jt: 0, jf: 1, k: 80 },
        libc::sock_filter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: 0xffff },
        libc::sock_filter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: 0 },
    ];
    let prog = libc::sock_fprog { len: ins.len() as u16, filter: ins.as_ptr() as *mut _ };
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            &prog as *const _ as *const libc::c_void,
            mem::size_of_val(&prog) as u32,
        )
    };
    if rc < 0 {
        return Err(format!("SO_ATTACH_FILTER: {}", io::Error::last_os_error()));
    }
    Ok(())
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// 返回 (FlowKey, 是否客户端->服务端, seq, TCP flags, payload)。
fn parse_ipv4_tcp(frame: &[u8]) -> Option<(FlowKey, bool, u32, u8, &[u8])> {
    if frame.len() < 14 + 20 + 20 {
        return None;
    }
    let ether = u16::from_be_bytes([frame[12], frame[13]]);
    if ether != 0x0800 {
        return None;
    }
    let ip = &frame[14..];
    let ihl = ((ip[0] & 0x0f) as usize) * 4;
    if ihl < 20 || ip.len() < ihl + 20 {
        return None;
    }
    if ip[9] != 6 {
        return None;
    }
    let total_len = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    if total_len == 0 || total_len < ihl || total_len > ip.len() {
        return None;
    }
    let src = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
    let dst = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);
    let tcp = &ip[ihl..total_len];
    if tcp.len() < 20 {
        return None;
    }
    let sport = u16::from_be_bytes([tcp[0], tcp[1]]);
    let dport = u16::from_be_bytes([tcp[2], tcp[3]]);
    let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
    let flags = tcp[13];
    let data_off = ((tcp[12] >> 4) as usize) * 4;
    if data_off < 20 || tcp.len() < data_off {
        return None;
    }
    let payload = &tcp[data_off..];

    let to_server = matches!(dport, 80 | 443) && !matches!(sport, 80 | 443);
    let key = if to_server {
        FlowKey { client_ip: src, client_port: sport, server_ip: dst, server_port: dport }
    } else if matches!(sport, 80 | 443) && !matches!(dport, 80 | 443) {
        FlowKey { client_ip: dst, client_port: dport, server_ip: src, server_port: sport }
    } else {
        return None;
    };
    Some((key, to_server, seq, flags, payload))
}

#[derive(Debug, PartialEq, Eq)]
enum TlsResult {
    Sni(String),
    NeedMore,
    NoSni,
}

fn parse_client_hello(buf: &[u8]) -> TlsResult {
    if buf.len() < 5 {
        return TlsResult::NeedMore;
    }
    if buf[0] != 0x16 {
        return TlsResult::NoSni;
    }
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if buf.len() < 5 + rec_len {
        return TlsResult::NeedMore;
    }
    let rec = &buf[5..5 + rec_len];
    if rec.len() < 4 || rec[0] != 0x01 {
        return TlsResult::NoSni;
    }
    let hs_len = ((rec[1] as usize) << 16) | ((rec[2] as usize) << 8) | rec[3] as usize;
    let body = &rec[4..];
    if body.len() < hs_len {
        return TlsResult::NeedMore;
    }
    let b = &body[..hs_len];
    if b.len() < 34 {
        return TlsResult::NoSni;
    }
    let mut p = 34; // version(2)+random(32)
    let sid_len = b.get(p).copied().unwrap_or(0) as usize;
    p += 1;
    if p + sid_len + 2 > b.len() {
        return TlsResult::NoSni;
    }
    p += sid_len;
    let cipher_len = u16::from_be_bytes([b[p], b[p + 1]]) as usize;
    p += 2;
    if p + cipher_len + 1 > b.len() {
        return TlsResult::NoSni;
    }
    p += cipher_len;
    let comp_len = b[p] as usize;
    p += 1;
    if p + comp_len + 2 > b.len() {
        return TlsResult::NoSni;
    }
    p += comp_len;
    let ext_len = u16::from_be_bytes([b[p], b[p + 1]]) as usize;
    p += 2;
    if p + ext_len > b.len() {
        return TlsResult::NeedMore;
    }
    let ext = &b[p..p + ext_len];
    let mut q = 0;
    while q + 4 <= ext.len() {
        let typ = u16::from_be_bytes([ext[q], ext[q + 1]]);
        let len = u16::from_be_bytes([ext[q + 2], ext[q + 3]]) as usize;
        q += 4;
        if q + len > ext.len() {
            return TlsResult::NoSni;
        }
        if typ == 0 {
            return parse_sni_ext(&ext[q..q + len]);
        }
        q += len;
    }
    TlsResult::NoSni
}

fn parse_sni_ext(ext: &[u8]) -> TlsResult {
    if ext.len() < 2 {
        return TlsResult::NoSni;
    }
    let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
    if ext.len() < 2 + list_len {
        return TlsResult::NeedMore;
    }
    let mut p = 2;
    let end = 2 + list_len;
    while p + 3 <= end {
        let typ = ext[p];
        let n = u16::from_be_bytes([ext[p + 1], ext[p + 2]]) as usize;
        p += 3;
        if p + n > end {
            return TlsResult::NoSni;
        }
        if typ == 0 {
            return match std::str::from_utf8(&ext[p..p + n]) {
                Ok(s) if is_domain(s) => TlsResult::Sni(s.to_string()),
                _ => TlsResult::NoSni,
            };
        }
        p += n;
    }
    TlsResult::NoSni
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client_hello(host: &str) -> Vec<u8> {
        let name = host.as_bytes();
        let mut sni = Vec::new();
        sni.extend_from_slice(&[0x00, 0x00]); // server_name extension type
        let list_len = 1 + 2 + name.len();
        let ext_len = 2 + list_len;
        sni.extend_from_slice(&(ext_len as u16).to_be_bytes());
        sni.extend_from_slice(&(list_len as u16).to_be_bytes());
        sni.push(0);
        sni.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni.extend_from_slice(name);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session id len
        body.extend_from_slice(&[0x00, 0x2f]); // cipher list length
        body.extend_from_slice(&[0u8; 47]); // 47-byte cipher list
        body.push(1);
        body.push(0); // one compression
        body.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        body.extend_from_slice(&sni);

        let mut hs = Vec::new();
        hs.push(0x01);
        hs.extend_from_slice(&[(body.len() >> 16) as u8, (body.len() >> 8) as u8, body.len() as u8]);
        hs.extend_from_slice(&body);

        let mut rec = Vec::new();
        rec.push(0x16);
        rec.extend_from_slice(&[0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn parse_sni_from_client_hello() {
        let pkt = client_hello("ads.example.com");
        assert_eq!(
            parse_client_hello(&pkt),
            TlsResult::Sni("ads.example.com".to_string())
        );
    }

    #[test]
    fn partial_client_hello_needs_more() {
        let pkt = client_hello("ads.example.com");
        assert_eq!(parse_client_hello(&pkt[..pkt.len() - 2]), TlsResult::NeedMore);
    }

    #[test]
    fn domain_rule_parser_is_conservative() {
        assert_eq!(
            parse_domain_line("||ads.example.com^"),
            Some((false, "ads.example.com".to_string()))
        );
        assert_eq!(
            parse_domain_line("@@||good.example.com^"),
            Some((true, "good.example.com".to_string()))
        );
        assert_eq!(parse_domain_line("||ads.example.com^$third-party"), None);
        assert_eq!(parse_domain_line("||ads.example.com^/path"), None);
        assert_eq!(parse_domain_line("example.com##.ad"), None);
    }

    #[test]
    fn suffix_match_and_allow_priority() {
        let dir = std::env::temp_dir().join(format!("netsanitizer-guard-test-{}", unix_ms()));
        std::fs::create_dir_all(&dir).unwrap();
        let feed = dir.join("feed.txt");
        std::fs::write(
            &feed,
            "block\tads.example.com\nallow\tvideo.example.com\n",
        )
        .unwrap();
        let m = Matcher::load(&feed).unwrap();
        assert_eq!(m.matched("x.ads.example.com"), Some("ads.example.com".to_string()));
        assert_eq!(m.matched("video.example.com"), None);
        assert_eq!(m.matched("cdn.video.example.com"), None);
        assert_eq!(m.matched("safe.example.com"), None);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn nft_element_line_is_five_tuple() {
        let key = FlowKey {
            client_ip: Ipv4Addr::new(192, 168, 10, 20),
            client_port: 54321,
            server_ip: Ipv4Addr::new(1, 2, 3, 4),
            server_port: 443,
        };
        let line = nft_add_element_line("netsanitizer_guard", "block_flow", &key, 15);
        assert_eq!(
            line.trim(),
            "add element inet netsanitizer_guard block_flow { 192.168.10.20 . 54321 . 1.2.3.4 . 443 timeout 15s }"
        );
    }

    #[test]
    fn nft_ident_is_restricted() {
        assert!(validate_ident("nft_table", "netsanitizer_guard").is_ok());
        assert!(validate_ident("nft_table", "netsanitizer; rm -rf /").is_err());
        assert!(validate_ident("nft_set", "block-flow").is_err());
    }
}
