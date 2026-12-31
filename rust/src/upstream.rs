//! 上游出口选择：直连 / HTTP CONNECT 代理 + 双路回退与代理熔断。
//!
//! 与 Go 端 `mitm/proxy_dial.go` 对齐的口径：
//! - `upstream_proxy` 只支持 `http://`（socks5/https 代理静默降级为直连并告警）；
//! - 代理路径必须发 `CONNECT host:port`，不能把请求行直接打到代理端口；
//! - 代理失败后允许回退直连（`upstream_fallback`，默认开）；
//! - 连续 3 次代理失败触发 60s 熔断，熔断期内直连，避免每个请求都吃一次代理超时。
//!
//! 这里的熔断/计数用进程内静态量，不做跨进程共享：Rust 边缘是单进程多线程，
//! 静态原子量足够；重启会清零，等价于“换进程重新探测”。

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

/// 单条路径建连上限。首跳失败要尽快切另一条，不能把坏代理拖到客户端超时。
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(6);
/// 连续失败多少次后熔断代理。
pub const BREAKER_THRESHOLD: u32 = 3;
/// 熔断窗口（秒）。
pub const BREAKER_COOLDOWN: u64 = 60;
/// CONNECT 响应头上限，防止坏代理无限灌数据。
const MAX_PROXY_HEADER: usize = 8 * 1024;

static PROXY_CONSECUTIVE_FAILS: AtomicU32 = AtomicU32::new(0);
static PROXY_BREAKER_OPEN_UNTIL: AtomicU64 = AtomicU64::new(0);
/// 代理路径成功次数（状态页展示，用来区分“代理没配”和“代理全挂”）。
pub static PROXY_OK: AtomicU64 = AtomicU64::new(0);
/// 代理路径失败次数。
pub static PROXY_FAIL: AtomicU64 = AtomicU64::new(0);
/// 回退到直连的次数。
pub static FALLBACK_HITS: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxySpec {
    /// `host:port`，已补默认端口。
    pub addr: String,
    /// 预拼好的 `Proxy-Authorization` 头值。
    pub auth: Option<String>,
}

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// 解析 `upstream_proxy`。空串/非 http scheme 返回 None（调用方视为直连）。
pub fn parse_proxy(raw: &str) -> Option<ProxySpec> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let (scheme, rest) = match s.split_once("://") {
        Some((a, b)) => (a.to_ascii_lowercase(), b),
        None => ("http".to_string(), s),
    };
    if scheme != "http" {
        return None;
    }
    let rest = rest.trim_end_matches('/');
    if rest.is_empty() || rest.contains('/') {
        return None;
    }
    let (auth, hostport) = match rest.rsplit_once('@') {
        Some((userinfo, hp)) => {
            let token = base64::engine::general_purpose::STANDARD.encode(userinfo);
            (Some(format!("Basic {token}")), hp)
        }
        None => (None, rest),
    };
    if hostport.is_empty() {
        return None;
    }
    let addr = if hostport.contains(':') {
        hostport.to_string()
    } else {
        format!("{hostport}:80")
    };
    // 形式校验：IP 直接过；域名要求是合法 host 形式。以前这里的
    // `&& !addr.contains(':')` 永远为 false（addr 必定含冒号），等于完全不校验，
    // `http://@#$%` 这类畸形值会一路带到 CONNECT 阶段才失败。
    if !proxy_addr_ok(&addr) {
        return None;
    }
    Some(ProxySpec { addr, auth })
}

/// 校验 `host:port`：IP 字面量或合法域名，端口必须是 1..=65535 的数字。
fn proxy_addr_ok(addr: &str) -> bool {
    if addr.parse::<SocketAddr>().is_ok() {
        return true;
    }
    let Some((host, port)) = addr.rsplit_once(':') else {
        return false;
    };
    if host.is_empty() || port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    match port.parse::<u16>() {
        Ok(0) | Err(_) => return false,
        Ok(_) => {}
    }
    // 允许方括号 IPv6（[::1]）
    if host.starts_with('[') && host.ends_with(']') {
        return host.len() > 2 && host[1..host.len() - 1].parse::<std::net::Ipv6Addr>().is_ok();
    }
    host.len() <= 255
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// 熔断是否生效。
pub fn breaker_open() -> bool {
    PROXY_BREAKER_OPEN_UNTIL.load(Ordering::Relaxed) > now_epoch()
}

fn note_proxy_success() {
    PROXY_OK.fetch_add(1, Ordering::Relaxed);
    PROXY_CONSECUTIVE_FAILS.store(0, Ordering::Relaxed);
    PROXY_BREAKER_OPEN_UNTIL.store(0, Ordering::Relaxed);
}

fn note_proxy_failure() {
    PROXY_FAIL.fetch_add(1, Ordering::Relaxed);
    let fails = PROXY_CONSECUTIVE_FAILS.fetch_add(1, Ordering::Relaxed) + 1;
    if fails >= BREAKER_THRESHOLD {
        PROXY_BREAKER_OPEN_UNTIL.store(now_epoch() + BREAKER_COOLDOWN, Ordering::Relaxed);
        eprintln!("netsanitizer-edge: upstream proxy breaker open for {BREAKER_COOLDOWN}s after {fails} failures");
    }
}

/// 通过 HTTP 代理建立到 `target`（host:port）的隧道。
async fn tunnel_via_proxy(spec: &ProxySpec, target: &str) -> io::Result<TcpStream> {
    let mut stream = timeout(CONNECT_TIMEOUT, TcpStream::connect(&spec.addr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("proxy connect {} timeout", spec.addr)))??
        ;
    let mut req = String::with_capacity(160);
    req.push_str(&format!(
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Connection: keep-alive\r\n"
    ));
    if let Some(auth) = &spec.auth {
        req.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
    }
    req.push_str("\r\n");
    timeout(CONNECT_TIMEOUT, stream.write_all(req.as_bytes()))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "proxy CONNECT write timeout"))??;

    // 分块读头：逐字节 read 会让每个 CONNECT 付上百次 syscall。
    // 代理在 200 之后不会主动发隧道数据（TLS ClientHello 由我们发起），
    // 所以头部之后若还有字节，只可能是异常早发，直接报错而不是静默丢。
    let mut head: Vec<u8> = Vec::with_capacity(256);
    let mut buf = [0u8; 512];
    let head_end = loop {
        let n = timeout(CONNECT_TIMEOUT, stream.read(&mut buf))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "proxy CONNECT response timeout"))??;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "proxy closed before CONNECT response",
            ));
        }
        let prev = head.len();
        head.extend_from_slice(&buf[..n]);
        if let Some(i) = find_head_end(&head, prev.saturating_sub(3)) {
            break i + 4;
        }
        if head.len() > MAX_PROXY_HEADER {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "proxy CONNECT response header too long",
            ));
        }
    };
    if head.len() > head_end {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "proxy sent early tunnel data",
        ));
    }
    head.truncate(head_end);
    let text = String::from_utf8_lossy(&head);
    let status_line = text.lines().next().unwrap_or("").trim().to_string();
    let code = status_line.split_whitespace().nth(1).unwrap_or("");
    if code != "200" {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!("proxy CONNECT {target}: {status_line}"),
        ));
    }
    Ok(stream)
}

/// 在 `buf` 里从 `from` 开始找 `\r\n\r\n`，返回起点下标。
fn find_head_end(buf: &[u8], from: usize) -> Option<usize> {
    if buf.len() < 4 {
        return None;
    }
    let start = from.min(buf.len() - 4);
    buf[start..]
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| start + i)
}

async fn dial_direct(orig: SocketAddr) -> io::Result<TcpStream> {
    // v6-only 站点多为境外/丢包链路（实测 336ms RTT、40% 丢包）：SYN 重传在
    // 1s/3s/7s，6s 超时会砍掉本可在 7s 建连的会话，表现为“时好时坏 502”。
    let limit = if target_is_v6(orig) {
        Duration::from_secs(10)
    } else {
        CONNECT_TIMEOUT
    };
    match timeout(limit, TcpStream::connect(orig)).await {
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("direct connect {orig} timeout {}s", limit.as_secs()),
        )),
        Ok(r) => r,
    }
}

/// 只直连（不碰代理）。代理路径在 TLS 握手阶段失败时用它做一次重试。
pub async fn dial_direct_pub(orig: SocketAddr) -> io::Result<TcpStream> {
    dial_direct(orig).await
}

/// 把 IPv4-mapped IPv6（`::ffff:1.2.3.4`）归一成 IPv4。
///
/// 双栈 `[::]:28080` 上来的 IPv4 连接，`getsockname()` 返回的是 mapped 形式；
/// 直接按 `is_ipv6()` 判定会把**所有 IPv4 目标**当成 v6 目标走“直连优先”，
/// 与代理优先口径相反（2026-12-26 实测：健康探测 `::ffff:127.0.0.1` 被判成 v6）。
fn norm_ip(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip {
        std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => std::net::IpAddr::V4(v4),
            None => ip,
        },
        _ => ip,
    }
}

/// 真实 v6 目标（排除 IPv4-mapped）。
fn target_is_v6(addr: SocketAddr) -> bool {
    matches!(norm_ip(addr.ip()), std::net::IpAddr::V6(_))
}

/// 目标 `host:port` 的“另一族”候选地址。
///
/// 本地 `http://` CONNECT 代理（apex 之类）普遍只做 IPv4；源站只发布 AAAA 时
/// 走代理必然在 TLS 阶段被 EOF，所以这里给 v6 目标留一条“换回 A 记录”的退路，
/// 反过来 v4 目标全挂时也能试 AAAA（happy-eyeballs 的最小实现）。
async fn alternate_addr(host: &str, port: u16, avoid: std::net::IpAddr) -> Option<SocketAddr> {
    let list = timeout(CONNECT_TIMEOUT, tokio::net::lookup_host((host, port)))
        .await
        .ok()?
        .ok()?;
    let avoid = norm_ip(avoid);
    let mut other_family = None;
    let mut any = None;
    for a in list {
        if norm_ip(a.ip()) == avoid {
            continue;
        }
        if any.is_none() {
            any = Some(a);
        }
        if norm_ip(a.ip()).is_ipv6() != avoid.is_ipv6() {
            other_family = Some(a);
            break;
        }
    }
    other_family.or(any)
}

/// 按“与目标族匹配的出口优先 + 失败换族”的顺序建立上游连接。
///
/// 与 Go 端 `mitm/proxy_dial.go` 对齐的口径：
/// - v4/双栈目标：代理优先（国内直连也能被回退兜住），失败直连，再换 AAAA；
/// - v6 目标：**直连优先**。本地 http 代理不支持 IPv6 CONNECT，代理优先会让
///   每个 AAAA-only 站点都在 TLS 阶段 EOF（2026-12-26 实测 test-ipv6 502），
///   直连不通才试代理，最后换 A 记录。
///
/// 返回 `(连接, 路径标签)`：`proxy` / `direct` / `direct-alt`。
pub async fn connect(
    proxy: Option<&ProxySpec>,
    fallback: bool,
    orig: SocketAddr,
    host: &str,
    port: u16,
) -> io::Result<(TcpStream, &'static str)> {
    let target = format!("{host}:{port}");
    let Some(spec) = proxy else {
        return match dial_direct(orig).await {
            Ok(s) => Ok((s, "direct")),
            Err(e) => match alternate_addr(host, port, orig.ip()).await {
                Some(alt) if fallback => {
                    FALLBACK_HITS.fetch_add(1, Ordering::Relaxed);
                    eprintln!("netsanitizer-edge: direct {target} failed ({e}); trying {alt}");
                    dial_direct(alt).await.map(|s| (s, "direct-alt"))
                }
                _ => Err(e),
            },
        };
    };

    if target_is_v6(orig) {
        match dial_direct(orig).await {
            Ok(s) => return Ok((s, "direct")),
            Err(e) => {
                eprintln!("netsanitizer-edge: direct v6 {target} failed ({e}); trying proxy next");
                if !breaker_open() {
                    match tunnel_via_proxy(spec, &target).await {
                        Ok(s) => {
                            note_proxy_success();
                            return Ok((s, "proxy"));
                        }
                        Err(pe) => {
                            note_proxy_failure();
                            eprintln!("netsanitizer-edge: proxy {target} failed ({pe})");
                        }
                    }
                }
                if fallback {
                    if let Some(alt) = alternate_addr(host, port, orig.ip()).await {
                        if let Ok(s) = dial_direct(alt).await {
                            FALLBACK_HITS.fetch_add(1, Ordering::Relaxed);
                            eprintln!("netsanitizer-edge: {target} fell back to {alt}");
                            return Ok((s, "direct-alt"));
                        }
                    }
                }
                Err(e)
            }
        }
    } else {
        if !breaker_open() {
            match tunnel_via_proxy(spec, &target).await {
                Ok(s) => {
                    note_proxy_success();
                    return Ok((s, "proxy"));
                }
                Err(e) => {
                    note_proxy_failure();
                    if !fallback {
                        return Err(e);
                    }
                    FALLBACK_HITS.fetch_add(1, Ordering::Relaxed);
                    eprintln!("netsanitizer-edge: upstream proxy {target} failed ({e}); falling back to direct");
                }
            }
        } else {
            FALLBACK_HITS.fetch_add(1, Ordering::Relaxed);
        }
        match dial_direct(orig).await {
            Ok(s) => Ok((s, "direct")),
            Err(e) => match alternate_addr(host, port, orig.ip()).await {
                Some(alt) if fallback => {
                    eprintln!("netsanitizer-edge: direct {target} failed ({e}); trying {alt}");
                    dial_direct(alt).await.map(|s| (s, "direct-alt"))
                }
                _ => Err(e),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_basic_http_proxy() {
        let p = parse_proxy("http://127.0.0.1:58760").unwrap();
        assert_eq!(p.addr, "127.0.0.1:58760");
        assert!(p.auth.is_none());
    }

    #[test]
    fn parse_default_port_and_auth() {
        let p = parse_proxy("http://user:pass@proxy.lan").unwrap();
        assert_eq!(p.addr, "proxy.lan:80");
        let auth = p.auth.unwrap();
        assert!(auth.starts_with("Basic "));
        assert_eq!(
            auth,
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode("user:pass")
            )
        );
    }

    #[test]
    fn reject_non_http_scheme() {
        assert!(parse_proxy("socks5://127.0.0.1:7890").is_none());
        assert!(parse_proxy("https://127.0.0.1:8443").is_none());
        assert!(parse_proxy("").is_none());
        assert!(parse_proxy("http://127.0.0.1:7890/path").is_none());
    }

    #[test]
    fn reject_malformed_host_port() {
        // 端口必须是数字且非 0；host 不能为空或含非法字符。
        assert!(parse_proxy("http://proxy.lan:abc").is_none());
        assert!(parse_proxy("http://proxy.lan:0").is_none());
        assert!(parse_proxy("http://:8080").is_none());
        assert!(parse_proxy("http://bad host:8080").is_none());
        assert!(parse_proxy("http://proxy.lan:99999").is_none());
        // 正常形式仍然接受
        assert!(parse_proxy("http://proxy.lan:8080").is_some());
        assert!(parse_proxy("http://[::1]:8080").is_some());
        assert!(parse_proxy("http://user:pass@proxy.lan:8080").is_some());
    }

    #[test]
    fn head_end_scans_only_new_bytes() {
        assert_eq!(find_head_end(b"HTTP/1.1 200 OK\r\n\r\n", 0), Some(15));
        assert_eq!(find_head_end(b"HTTP/1.1 200 OK\r\n\r", 0), None);
    }

    #[test]
    fn breaker_opens_after_threshold() {
        // 只验证熔断计数逻辑，不触发真实网络。
        PROXY_CONSECUTIVE_FAILS.store(0, Ordering::Relaxed);
        PROXY_BREAKER_OPEN_UNTIL.store(0, Ordering::Relaxed);
        for _ in 0..BREAKER_THRESHOLD {
            note_proxy_failure();
        }
        assert!(breaker_open());
        note_proxy_success();
        assert!(!breaker_open());
    }
}
