//! UCI 配置读取：复刻 Go `internal/config` 的解析规则。
//!
//! 只负责读取与默认值；不绑定任何 socket，便于 `--print-config` 与单元测试。

use std::collections::BTreeMap;
use std::fs;
use std::io;

#[derive(Debug, Clone, Default)]
pub struct Config {
    pub opts: BTreeMap<String, String>,
}

impl Config {
    pub fn load(path: &str) -> io::Result<Self> {
        let text = fs::read_to_string(path)?;
        Ok(Self::parse(&text))
    }

    pub fn parse(text: &str) -> Self {
        let mut out = Config::default();
        let mut in_main = false;
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut fields = line.split_whitespace();
            let Some(kind) = fields.next() else { continue };
            match kind {
                "config" => {
                    let typ = fields.next().unwrap_or("");
                    in_main = typ == "netsanitizer";
                }
                "option" if in_main => {
                    let key = fields.next().unwrap_or("");
                    let val = join_value(fields.collect::<Vec<_>>());
                    if !key.is_empty() {
                        out.opts.insert(key.to_string(), val);
                    }
                }
                "list" if in_main => {
                    let key = fields.next().unwrap_or("");
                    let val = join_value(fields.collect::<Vec<_>>());
                    if !key.is_empty() {
                        let old = out.opts.get(key).cloned().unwrap_or_default();
                        if old.is_empty() {
                            out.opts.insert(key.to_string(), val);
                        } else {
                            out.opts.insert(key.to_string(), format!("{old} {val}"));
                        }
                    }
                }
                _ => {}
            }
        }
        out
    }

    pub fn get(&self, key: &str, def: &str) -> String {
        self.opts
            .get(key)
            .filter(|v| !v.is_empty())
            .cloned()
            .unwrap_or_else(|| def.to_string())
    }

    pub fn get_bool(&self, key: &str, def: bool) -> bool {
        match self.opts.get(key).map(|s| s.as_str()) {
            Some("1") | Some("true") | Some("on") | Some("TRUE") | Some("ON") => true,
            Some("0") | Some("false") | Some("off") | Some("FALSE") | Some("OFF") => false,
            Some("") | None => def,
            Some(_) => def,
        }
    }

    pub fn get_int(&self, key: &str, def: i64) -> i64 {
        self.opts
            .get(key)
            .and_then(|v| v.trim().parse::<i64>().ok())
            .unwrap_or(def)
    }

    pub fn listen(&self) -> String {
        self.get("listen", "0.0.0.0:18080")
    }

    pub fn dns_listen(&self) -> String {
        self.get("dns_listen", "127.0.0.1:15353")
    }

    pub fn quic_port(&self) -> i64 {
        self.get_int("quic_port", 18443)
    }

    pub fn instances(&self) -> i64 {
        self.get_int("instances", 0)
    }

    pub fn process_mode(&self) -> String {
        self.get("process_mode", "multi")
    }

    pub fn decrypt_mode(&self) -> String {
        self.get("decrypt_mode", "smart")
    }

    pub fn ech_mode(&self) -> String {
        self.get("ech_mode", "dns-strip")
    }

    pub fn quic_mode(&self) -> String {
        self.get("quic_mode", "block")
    }

    pub fn dns_mode(&self) -> String {
        self.get("dns_mode", "observe")
    }

    pub fn ca_dir(&self) -> String {
        self.get("ca_dir", "/etc/netsanitizer/certs")
    }

    pub fn cert_cache(&self) -> i64 {
        self.get_int("cert_cache", 4096)
    }

    pub fn status_path(&self) -> String {
        self.get("status", "/tmp/netsanitizer-18080.status")
    }

    pub fn to_json(&self) -> serde_json::Value {
        let map: serde_json::Map<String, serde_json::Value> = self
            .opts
            .iter()
            .map(|(k, v)| (k.clone(), serde_json::Value::String(v.clone())))
            .collect();
        serde_json::Value::Object(map)
    }
}

fn join_value(parts: Vec<&str>) -> String {
    let s = parts.join(" ");
    let s = s.trim();
    if s.len() >= 2 {
        let bytes = s.as_bytes();
        if (bytes[0] == b'\'' && bytes[s.len() - 1] == b'\'')
            || (bytes[0] == b'"' && bytes[s.len() - 1] == b'"')
        {
            return s[1..s.len() - 1].to_string();
        }
    }
    s.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
config netsanitizer 'main'
    option enabled '1'
    option mode 'transparent'
    option listen '0.0.0.0:18080'
    option decrypt_mode 'smart'
    option process_mode 'multi'
    list domains 'example.com'
    list domains 'foo.example.com'
"#;

    #[test]
    fn parses_main_options_and_lists() {
        let cfg = Config::parse(SAMPLE);
        assert_eq!(cfg.listen(), "0.0.0.0:18080");
        assert_eq!(cfg.decrypt_mode(), "smart");
        assert!(cfg.get_bool("enabled", false));
        assert_eq!(cfg.get("domains", ""), "example.com foo.example.com");
    }

    #[test]
    fn defaults_match_go() {
        let cfg = Config::parse("config netsanitizer 'main'\n");
        assert_eq!(cfg.dns_listen(), "127.0.0.1:15353");
        assert_eq!(cfg.quic_port(), 18443);
        assert_eq!(cfg.dns_mode(), "observe");
        assert_eq!(cfg.ca_dir(), "/etc/netsanitizer/certs");
    }
}
