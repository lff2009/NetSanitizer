//! 查询方 MAC 还原：把 dnsmasq `--add-mac` 追加的 MAC 还原成局域网标签。
//!
//! 与 Go `internal/dnsstrip/clientid.go` 同口径：数据源优先 DHCP 租约，
//! 其次 `/etc/ethers`，最后 `/proc/net/arp`（路由器关掉 DHCPv4 时只有 ARP 可用）。
//! 15 秒刷新节流；遇到没见过的 MAC 且距上次刷新超过 2 秒时补读一次，
//! 避免新设备上线后一直显示 `mac:xx`。

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Clone, Default, Debug)]
struct ClientInfo {
    ip: String,
    host: String,
}

pub struct Resolver {
    inner: Mutex<Inner>,
}

struct Inner {
    last: Option<Instant>,
    by_mac: HashMap<String, ClientInfo>,
}

impl Default for Resolver {
    fn default() -> Self {
        Self::new()
    }
}

impl Resolver {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(Inner { last: None, by_mac: HashMap::new() }),
        }
    }

    /// 返回可直接展示的客户端标签：`host (ip)` / `ip` / `mac:xx`。
    pub fn lookup(&self, mac: &str) -> String {
        let mac = normalize_mac(mac);
        if mac.is_empty() {
            return String::new();
        }
        let now = Instant::now();
        let Ok(mut g) = self.inner.lock() else {
            return format!("mac:{mac}");
        };
        let stale = g.last.map(|t| now.duration_since(t) > Duration::from_secs(15)).unwrap_or(true);
        let unknown_recent = !g.by_mac.contains_key(&mac)
            && g.last.map(|t| now.duration_since(t) > Duration::from_secs(2)).unwrap_or(true);
        if stale || unknown_recent {
            g.by_mac = read_all();
            g.last = Some(now);
        }
        match g.by_mac.get(&mac) {
            Some(info) => {
                if !info.host.is_empty() && info.host != "*" {
                    if info.ip.is_empty() {
                        info.host.clone()
                    } else {
                        format!("{} ({})", info.host, info.ip)
                    }
                } else if !info.ip.is_empty() {
                    info.ip.clone()
                } else {
                    format!("mac:{mac}")
                }
            }
            None => format!("mac:{mac}"),
        }
    }
}

fn read_all() -> HashMap<String, ClientInfo> {
    let mut by_mac: HashMap<String, ClientInfo> = HashMap::new();
    read_leases(&mut by_mac);
    read_ethers(&mut by_mac);
    read_arp(&mut by_mac);
    by_mac
}

/// `/tmp/dhcp.leases`：`<expiry> <mac> <ip> <hostname> <clientid>`
fn read_leases(by_mac: &mut HashMap<String, ClientInfo>) {
    let Ok(text) = std::fs::read_to_string("/tmp/dhcp.leases") else {
        return;
    };
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 4 {
            continue;
        }
        let mac = normalize_mac(f[1]);
        if mac.is_empty() || f[2].parse::<std::net::IpAddr>().is_err() {
            continue;
        }
        let host = if f[3] == "*" { String::new() } else { f[3].to_string() };
        by_mac.insert(mac, ClientInfo { ip: f[2].to_string(), host });
    }
}

/// `/etc/ethers`：`<mac> <ip|hostname>`
fn read_ethers(by_mac: &mut HashMap<String, ClientInfo>) {
    let Ok(text) = std::fs::read_to_string("/etc/ethers") else {
        return;
    };
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 2 {
            continue;
        }
        let mac = normalize_mac(f[0]);
        if mac.is_empty() {
            continue;
        }
        let e = by_mac.entry(mac).or_default();
        if f[1].parse::<std::net::IpAddr>().is_ok() {
            e.ip = f[1].to_string();
        } else if e.host.is_empty() {
            e.host = f[1].to_string();
        }
    }
}

/// `/proc/net/arp`：IP HWtype Flags HWaddress Mask Device
fn read_arp(by_mac: &mut HashMap<String, ClientInfo>) {
    let Ok(text) = std::fs::read_to_string("/proc/net/arp") else {
        return;
    };
    for (i, line) in text.lines().enumerate() {
        if i == 0 {
            continue;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 4 {
            continue;
        }
        let mac = normalize_mac(f[3]);
        if f[0].parse::<std::net::IpAddr>().is_err() || mac.is_empty() {
            continue;
        }
        let e = by_mac.entry(mac).or_default();
        if e.ip.is_empty() {
            e.ip = f[0].to_string();
        }
    }
}

/// 归一化 MAC：小写冒号分隔；兼容 12 位无分隔写法；全零视为无效。
pub fn normalize_mac(s: &str) -> String {
    let s = s.trim().to_ascii_lowercase();
    if s.is_empty() || s == "00:00:00:00:00:00" {
        return String::new();
    }
    let out = if s.len() == 12 && !s.contains(':') && !s.contains('-') && !s.contains('.') {
        let mut out = String::with_capacity(17);
        for i in 0..12 {
            if i > 0 && i % 2 == 0 {
                out.push(':');
            }
            out.push_str(&s[i..i + 1]);
        }
        out
    } else {
        s.replace('-', ":")
    };
    let parts: Vec<&str> = out.split(':').collect();
    if parts.len() != 6 || parts.iter().any(|p| p.len() != 2 || !p.chars().all(|c| c.is_ascii_hexdigit()))
    {
        return String::new();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_plain_hex_and_dashes() {
        assert_eq!(normalize_mac("AABBCCDDEEFF"), "aa:bb:cc:dd:ee:ff");
        assert_eq!(normalize_mac("AA-BB-CC-DD-EE-FF"), "aa:bb:cc:dd:ee:ff");
    }

    #[test]
    fn rejects_zero_and_garbage() {
        assert!(normalize_mac("00:00:00:00:00:00").is_empty());
        assert!(normalize_mac("not-a-mac").is_empty());
        assert!(normalize_mac("").is_empty());
    }
}
