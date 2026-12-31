//! 独立 HTML 净化 sidecar。
//!
//! 协议（Unix socket，长度前缀，避免 2MB HTML 走 JSON 转义）：
//!   request:  u32 header_len | header_json | u32 body_len | body
//!   response: u32 header_len | header_json | u32 body_len | body
//!
//! header_json: {"host":"...","selectors":["..."]}
//! 响应 header: {"ok":true,"removed":n,"changed":bool,"aborted":null,"error":null}

use std::fs;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Instant;

use netsanitizer_engine::htmlclean::{clean, MAX_BODY, MAX_SELECTORS};
use serde::{Deserialize, Serialize};

const DEFAULT_SOCKET: &str = "/tmp/netsanitizer-html.sock";
const MAX_HEADER: usize = 256 * 1024;
const MAX_CONNS: usize = 6;
// 0 表示不额外限制（由 htmlclean::MAX_BODY 兜底）。
static MAX_ABORT_BYTES: AtomicUsize = AtomicUsize::new(0);
// 空命中日志采样计数。
static SAMPLE: AtomicUsize = AtomicUsize::new(0);

#[derive(Debug, Deserialize)]
struct Request {
    #[serde(default)]
    host: String,
    #[serde(default)]
    selectors: Vec<String>,
}

#[derive(Debug, Serialize)]
struct Response {
    ok: bool,
    removed: usize,
    changed: bool,
    aborted: Option<String>,
    error: Option<String>,
    ms: u64,
}

fn read_u32(r: &mut impl Read) -> io::Result<Option<u32>> {
    let mut b = [0u8; 4];
    match r.read_exact(&mut b) {
        Ok(()) => Ok(Some(u32::from_be_bytes(b))),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
        Err(e) => Err(e),
    }
}

fn read_frame(r: &mut impl Read, max: usize) -> io::Result<Option<Vec<u8>>> {
    let Some(n) = read_u32(r)? else { return Ok(None) };
    let n = n as usize;
    if n > max {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "frame too large"));
    }
    let mut buf = Vec::with_capacity(n);
    r.take(n as u64).read_to_end(&mut buf)?;
    if buf.len() != n {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short frame"));
    }
    Ok(Some(buf))
}

fn write_response(mut s: &UnixStream, resp: &Response, body: &[u8]) -> io::Result<()> {
    let h = serde_json::to_vec(resp).unwrap_or_default();
    s.write_all(&(h.len() as u32).to_be_bytes())?;
    s.write_all(&h)?;
    s.write_all(&(body.len() as u32).to_be_bytes())?;
    s.write_all(body)?;
    s.flush()
}

fn handle(mut s: UnixStream) {
    let started = Instant::now();
    let _ = s.set_read_timeout(Some(std::time::Duration::from_millis(150)));
    let _ = s.set_write_timeout(Some(std::time::Duration::from_millis(150)));

    let header = match read_frame(&mut s, MAX_HEADER) {
        Ok(Some(v)) => v,
        Ok(None) => return,
        Err(e) => {
            let resp = Response { ok: false, removed: 0, changed: false, aborted: None, error: Some(e.to_string()), ms: 0 };
            let _ = write_response(&s, &resp, &[]);
            return;
        }
    };
    let body = match read_frame(&mut s, MAX_BODY) {
        Ok(Some(v)) => v,
        Ok(None) => return,
        Err(e) => {
            let resp = Response { ok: false, removed: 0, changed: false, aborted: None, error: Some(e.to_string()), ms: 0 };
            let _ = write_response(&s, &resp, &[]);
            return;
        }
    };

    let req: Request = match serde_json::from_slice(&header) {
        Ok(v) => v,
        Err(e) => {
            let resp = Response { ok: false, removed: 0, changed: false, aborted: None, error: Some(e.to_string()), ms: 0 };
            let _ = write_response(&s, &resp, &[]);
            return;
        }
    };
    let selectors: Vec<String> = req.selectors.into_iter().take(MAX_SELECTORS).collect();
    // init 脚本按 Go 版 CLI 传 --max-bytes，这里必须认；超大页面直接 aborted，
    // 由 Go 侧走规则引擎兜底，避免单页净化吃掉整个响应预算。
    let cap = MAX_ABORT_BYTES.load(Ordering::Relaxed);
    if cap > 0 && body.len() > cap {
        let resp = Response {
            ok: false,
            removed: 0,
            changed: false,
            aborted: Some("too_large".into()),
            error: None,
            ms: started.elapsed().as_millis() as u64,
        };
        let _ = write_response(&s, &resp, &[]);
        let _ = s.shutdown(Shutdown::Both);
        return;
    }
    let r = clean(&body, &selectors);
    let ms = started.elapsed().as_millis() as u64;
    // 诊断埋点：空命中采样 1/8，命中全记。用来区分“侧车没工作”和
    // “页面静态 HTML 里确实没有广告节点”——两者在计数上都是 removed=0。
    if r.removed > 0 || r.aborted.is_some() {
        eprintln!(
            "netsanitizer-html: {} host={} sels={} removed={} aborted={:?} bytes={} ms={}",
            if r.removed > 0 { "hit" } else { "abort" },
            req.host,
            selectors.len(),
            r.removed,
            r.aborted,
            body.len(),
            ms
        );
    } else if SAMPLE.fetch_add(1, Ordering::Relaxed) % 8 == 0 {
        eprintln!(
            "netsanitizer-html: nohit host={} sels={} bytes={} ms={}",
            req.host,
            selectors.len(),
            body.len(),
            ms
        );
    }
    let resp = Response {
        ok: r.aborted.is_none(),
        removed: r.removed,
        changed: r.changed,
        aborted: r.aborted,
        error: None,
        ms,
    };
    let _ = write_response(&s, &resp, &r.body);
    let _ = s.shutdown(Shutdown::Both);
}

fn main() {
    let mut socket = DEFAULT_SOCKET.to_string();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--socket" => {
                match args.next() {
                    Some(v) => socket = v,
                    None => {
                        eprintln!("--socket requires a path");
                        std::process::exit(2);
                    }
                }
            }
            "--max-bytes" => {
                match args.next().and_then(|v| v.parse::<usize>().ok()) {
                    Some(v) => MAX_ABORT_BYTES.store(v, Ordering::Relaxed),
                    None => {
                        eprintln!("--max-bytes requires a number");
                        std::process::exit(2);
                    }
                }
            }
            "--version" | "-V" => {
                println!("netsanitizer-html {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            "--help" | "-h" => {
                println!("netsanitizer-html [--socket /tmp/netsanitizer-html.sock] [--max-bytes N]");
                return;
            }
            other => {
                eprintln!("unknown argument: {other}");
                eprintln!("netsanitizer-html [--socket /tmp/netsanitizer-html.sock] [--max-bytes N]");
                std::process::exit(2);
            }
        }
    }

    let p = Path::new(&socket);
    // A live sidecar must keep ownership of the socket. Unlinking it here would
    // make the old process unreachable while the new one appears healthy.
    if p.exists() {
        match UnixStream::connect(p) {
            Ok(s) => {
                let _ = s.set_read_timeout(Some(std::time::Duration::from_millis(200)));
                eprintln!("netsanitizer-html already running on {socket}");
                std::process::exit(1);
            }
            Err(_) => {
                let _ = fs::remove_file(p);
            }
        }
    }
    if let Some(dir) = p.parent() {
        let _ = fs::create_dir_all(dir);
    }
    let listener = match UnixListener::bind(p) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("bind {socket} failed: {e}");
            std::process::exit(1);
        }
    };
    let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o660));
    eprintln!("netsanitizer-html listening on {socket}");

    let active = Arc::new(AtomicUsize::new(0));
    for conn in listener.incoming() {
        let s = match conn {
            Ok(v) => v,
            Err(_) => continue,
        };
        let n = active.fetch_add(1, Ordering::Relaxed) + 1;
        if n > MAX_CONNS {
            active.fetch_sub(1, Ordering::Relaxed);
            let resp = Response { ok: false, removed: 0, changed: false, aborted: None, error: Some("busy".into()), ms: 0 };
            let _ = write_response(&s, &resp, &[]);
            continue;
        }
        let active = Arc::clone(&active);
        thread::spawn(move || {
            handle(s);
            active.fetch_sub(1, Ordering::Relaxed);
        });
    }
}

