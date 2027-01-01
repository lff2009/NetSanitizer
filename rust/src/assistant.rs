//! 页面端“规则选择助手”的 Rust 移植（对齐 Go `internal/mitm/assistant.go`）。
//!
//! 职责三件事：
//! 1. 给被解密的主文档注入选择助手脚本（悬浮按钮 + 拾取器 + 保存）；
//! 2. 在边缘本地拦下 `/.well-known/netsanitizer-assistant/rules`，避免请求落到源站；
//! 3. 校验后把规则写入 `assistant_rules`（默认 `/etc/netsanitizer/rules.d/99-assistant.txt`），
//!    再触发一次 `ubus call netsanitizer reload` 让规则热载生效。
//!
//! 与 Go 的差异：Go 每个进程随机生成 token 且不落盘，Rust 也随机生成；
//! 若 uci 里显式配了 `assistant_token`，则用它（便于双边缘一致与排障）。

use std::io::{Read, Write};
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const PATH: &str = "/.well-known/netsanitizer-assistant/rules";
/// 助手规则直接写进 LuCI「自定义规则」页的文件，用户不用去别处找；
/// 旧版单独写的 `99-assistant.txt` 在启动时合并进来。
pub const CUSTOM_RULES: &str = "/etc/netsanitizer/rules.d/99-custom.txt";
pub const LEGACY_RULES: &str = "/etc/netsanitizer/rules.d/99-assistant.txt";
const LEGACY_STUB: &str =
    "! 本文件的规则已合并到 99-custom.txt（设置页 → 自定义规则），可在这两处手工修改\n";
pub const MAX_RULE_LEN: usize = 1024;
pub const MAX_BODY: usize = 8 * 1024;

/// 与 Go `assistantJS` 逐字同源；占位符在注入时替换。
const ASSISTANT_JS: &str = include_str!("../assets/assistant.js");

#[derive(Clone, Debug)]
pub struct Config {
    pub enabled: bool,
    pub token: String,
    pub hotkey: String,
    pub rules_path: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enabled: true,
            token: String::new(),
            hotkey: "Alt+A".to_string(),
            rules_path: CUSTOM_RULES.to_string(),
        }
    }
}

/// 归一化规则落盘位置：空值或仍是旧版独立文件时，一律指向自定义规则文件。
/// 与 Go `assistantRulesPath` 同口径，双边缘不能各写各的。
pub fn normalize_rules_path(raw: &str) -> String {
    let p = raw.trim();
    if p.is_empty() || Path::new(p) == Path::new(LEGACY_RULES) {
        return CUSTOM_RULES.to_string();
    }
    p.to_string()
}

pub struct Assistant {
    cfg: Config,
    token: String,
    write_lock: Mutex<()>,
    last_reload: Mutex<Option<Instant>>,
}

impl Assistant {
    pub fn new(cfg: Config) -> Self {
        let mut cfg = cfg;
        cfg.hotkey = sanitize_hotkey(&cfg.hotkey);
        cfg.rules_path = normalize_rules_path(&cfg.rules_path);
        let token = {
            let t = cfg.token.trim();
            if t.is_empty() {
                random_token()
            } else {
                t.to_string()
            }
        };
        cfg.token = token.clone();
        Self {
            cfg,
            token,
            write_lock: Mutex::new(()),
            last_reload: Mutex::new(None),
        }
    }

    pub fn enabled(&self) -> bool {
        self.cfg.enabled && !self.token.is_empty()
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    /// 注入到 HTML 的助手脚本；关闭或没有 token 时返回空串（与 Go 同口径）。
    pub fn script(&self) -> String {
        if !self.enabled() {
            return String::new();
        }
        ASSISTANT_JS
            .replace("__NETSANITIZER_TOKEN__", &self.token)
            .replace("__NETSANITIZER_HOTKEY__", &self.cfg.hotkey)
    }

    /// 处理保留路径。返回 (HTTP 状态码, JSON 正文)。
    pub fn handle(&self, method: &str, token_header: &str, body: &[u8]) -> (u16, String) {
        if !self.cfg.enabled {
            return (404, r#"{"ok":false,"error":"disabled"}"#.to_string());
        }
        if method != "POST" {
            return (403, r#"{"ok":false,"error":"method"}"#.to_string());
        }
        if self.token.is_empty() || token_header != self.token {
            return (403, r#"{"ok":false,"error":"token"}"#.to_string());
        }
        if body.len() > MAX_BODY {
            return (400, r#"{"ok":false,"error":"large"}"#.to_string());
        }
        let req: serde_json::Value = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(_) => return (400, r#"{"ok":false,"error":"json"}"#.to_string()),
        };
        let action = req.get("action").and_then(|v| v.as_str()).unwrap_or("").trim();
        let rule = req.get("rule").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
        if !valid_rule(&rule) {
            return (400, r#"{"ok":false,"error":"rule"}"#.to_string());
        }
        match self.write_rule(action, &rule) {
            Ok(count) => {
                self.reload();
                (200, format!(r#"{{"ok":true,"count":{count}}}"#))
            }
            Err(e) => (500, format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(&e.to_string()))),
        }
    }

    /// 追加/删除一条规则。目标文件就是 LuCI「自定义规则」页那份，所以只能改自己这一行：
    /// 注释、空行、分组顺序、用户手写的其它规则全部按原样保留。先写 `.tmp.<pid>` 再 rename。
    pub fn write_rule(&self, action: &str, rule: &str) -> std::io::Result<usize> {
        let _guard = self.write_lock.lock().unwrap_or_else(|p| p.into_inner());
        let path = self.cfg.rules_path.as_str();
        let raw = std::fs::read(path).unwrap_or_default();
        let text = String::from_utf8_lossy(&raw).replace("\r\n", "\n");
        let mut lines: Vec<&str> = text.split('\n').collect();
        if lines.last() == Some(&"") {
            lines.pop();
        }
        let add = action != "delete";
        let mut out: Vec<String> = Vec::with_capacity(lines.len() + 1);
        let mut seen = false;
        for line in lines {
            let t = line.trim();
            let is_rule = !t.is_empty() && !t.starts_with('!') && !t.starts_with('#');
            if is_rule && t == rule {
                seen = true;
                if !add {
                    continue;
                }
            }
            out.push(line.to_string());
        }
        if add && !seen {
            out.push(rule.to_string());
        }
        let mut buf = String::with_capacity(out.len() * 48 + 64);
        for line in &out {
            buf.push_str(line);
            buf.push('\n');
        }
        if let Some(parent) = Path::new(path).parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = format!("{path}.tmp.{}", std::process::id());
        {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(buf.as_bytes())?;
            f.flush()?;
        }
        if let Err(e) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        Ok(count_rules(&out))
    }

    /// 把旧版 99-assistant.txt 的规则并进自定义规则文件，再把旧文件收成一行注释。
    /// 幂等：重复调用不会重复写入。
    pub fn migrate_legacy(&self) -> usize {
        let raw = match std::fs::read(LEGACY_RULES) {
            Ok(v) => v,
            Err(_) => return 0,
        };
        let text = String::from_utf8_lossy(&raw).to_string();
        let legacy: Vec<String> = text
            .split('\n')
            .map(|s| s.trim())
            .filter(|s| !s.is_empty() && !s.starts_with('!') && !s.starts_with('#'))
            .map(|s| s.to_string())
            .collect();
        if legacy.is_empty() {
            return 0;
        }
        let mut moved = 0;
        for r in &legacy {
            if self.write_rule("add", r).is_err() {
                break;
            }
            moved += 1;
        }
        if moved == legacy.len() {
            if std::fs::write(LEGACY_RULES, LEGACY_STUB).is_ok() {
                eprintln!("assistant: migrated {moved} legacy rules into {CUSTOM_RULES}");
            }
        }
        if moved > 0 {
            self.reload();
        }
        moved
    }

    /// 写规则后热载。放到独立线程里做，避免阻塞边缘请求；10 秒内只触发一次。
    pub fn reload(&self) {
        let mut last = self.last_reload.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(t) = *last {
            if t.elapsed() < Duration::from_secs(10) {
                return;
            }
        }
        *last = Some(Instant::now());
        drop(last);
        let token = self.token.clone();
        std::thread::spawn(move || {
            let _ = token;
            std::thread::sleep(Duration::from_millis(150));
            let ubus = ["/bin/ubus", "/sbin/ubus", "/usr/bin/ubus"]
                .into_iter()
                .find(|p| Path::new(p).exists());
            let ok = match ubus {
                Some(u) => std::process::Command::new(u)
                    .args(["call", "netsanitizer", "reload"])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false),
                None => std::process::Command::new("/etc/init.d/netsanitizer")
                    .arg("reload")
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false),
            };
            if !ok {
                eprintln!("assistant: reload failed");
            }
        });
    }
}

/// 收敛快捷键到安全字符集，只接受“修饰键+主键”形式。
pub fn sanitize_hotkey(v: &str) -> String {
    let kept: String = v
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '+')
        .collect();
    if kept.is_empty() || kept.len() > 32 || !kept.contains('+') {
        return "Alt+A".to_string();
    }
    kept
}

/// 只数“会被当规则加载”的行，注释与空行不算（与 Go `countRuleLines` 同口径）。
fn count_rules(lines: &[String]) -> usize {
    lines
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && !s.starts_with('!') && !s.starts_with('#'))
        .count()
}

/// 只接受可表达的规则形态：`||`/`@@` 网络规则，或 `host##`/`#@#`/`#?#`/`#$?#` 元素隐藏。
pub fn valid_rule(rule: &str) -> bool {
    if rule.is_empty() || rule.len() > MAX_RULE_LEN || rule.contains('\n') || rule.contains('\r') {
        return false;
    }
    if rule.starts_with("||") || rule.starts_with("@@") {
        return true;
    }
    for sep in ["##", "#@#", "#?#", "#$?#"] {
        if let Some(i) = rule.find(sep) {
            if i > 0 && i + sep.len() < rule.len() {
                return true;
            }
        }
    }
    false
}

fn json_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// 16 字节 urandom 转 32 位十六进制；读不到 urandom 时退化为时间+PID 派生。
fn random_token() -> String {
    let mut buf = [0u8; 16];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        if f.read_exact(&mut buf).is_ok() {
            return hex(&buf);
        }
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let pid = std::process::id() as u64;
    let mut x = nanos ^ (pid << 32) ^ 0x9e37_79b9_7f4a_7c15;
    for i in 0..2 {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        buf[i * 8..i * 8 + 8].copy_from_slice(&x.to_be_bytes());
    }
    hex(&buf)
}

fn hex(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push(H[(x >> 4) as usize] as char);
        s.push(H[(x & 0xf) as usize] as char);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_assistant(name: &str) -> (Assistant, String) {
        let path = std::env::temp_dir().join(format!("netsanitizer-assistant-{name}-{}.txt", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let cfg = Config {
            enabled: true,
            token: "tok".to_string(),
            hotkey: "alt+a".to_string(),
            rules_path: path.to_string_lossy().to_string(),
        };
        (Assistant::new(cfg), path.to_string_lossy().to_string())
    }

    #[test]
    fn hotkey_is_sanitized() {
        assert_eq!(sanitize_hotkey("Alt+A"), "Alt+A");
        assert_eq!(sanitize_hotkey("ctrl+shift+k"), "ctrl+shift+k");
        assert_eq!(sanitize_hotkey("F8"), "Alt+A");
        assert_eq!(sanitize_hotkey("Alt+<script>"), "Alt+script");
    }

    #[test]
    fn rule_validation() {
        assert!(valid_rule("||ads.example^"));
        assert!(valid_rule("example.com##.banner"));
        assert!(valid_rule("example.com#@#.banner"));
        assert!(!valid_rule("example.com##"));
        assert!(!valid_rule("##.banner"));
        assert!(!valid_rule("foo\nbar"));
        assert!(!valid_rule(&"x".repeat(MAX_RULE_LEN + 1)));
    }

    #[test]
    fn script_requires_token() {
        let cfg = Config { enabled: true, token: String::new(), ..Config::default() };
        let a = Assistant::new(cfg);
        // 空 token 会在构造时随机生成，因此脚本仍然可注入。
        assert!(a.enabled());
        let js = a.script();
        assert!(js.contains("netsanitizerAssistant"));
        assert!(js.contains(a.token()));
        let off = Assistant::new(Config { enabled: false, ..Config::default() });
        assert!(off.script().is_empty());
    }

    #[test]
    fn write_and_delete_rule() {
        let (a, path) = tmp_assistant("write");
        let n = a.write_rule("add", "||ads.example^").unwrap();
        assert_eq!(n, 1);
        let n = a.write_rule("add", "example.com##.banner").unwrap();
        assert_eq!(n, 2);
        // 重复 add 不重复写入
        let n = a.write_rule("add", "example.com##.banner").unwrap();
        assert_eq!(n, 2);
        let n = a.write_rule("delete", "||ads.example^").unwrap();
        assert_eq!(n, 1);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("example.com##.banner"));
        assert!(!text.contains("||ads.example^"));
        let _ = std::fs::remove_file(&path);
    }

    // 目标文件是用户在 LuCI「自定义规则」页手写的那份：只允许动自己这一行，
    // 注释、空行、分组顺序都不能被重排或丢掉。
    #[test]
    fn write_rule_keeps_user_content() {
        let (a, path) = tmp_assistant("keep");
        let orig = "! 用户注释\n||t7z.cupid.iqiyi.com^$important\n\n# 分组：爱奇艺\niqiyi.com##.qy-plist-ad\n";
        std::fs::write(&path, orig).unwrap();
        let n = a.write_rule("add", "bilibili.com##.rec").unwrap();
        assert_eq!(n, 3);
        let after = std::fs::read_to_string(&path).unwrap();
        assert!(after.starts_with(orig), "user content changed: {after}");
        assert!(after.ends_with("bilibili.com##.rec\n"));
        // 重复添加不重复写
        assert_eq!(a.write_rule("add", "bilibili.com##.rec").unwrap(), 3);
        // 删掉后回到原文
        assert_eq!(a.write_rule("delete", "bilibili.com##.rec").unwrap(), 2);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), orig);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn rules_path_normalizes_to_custom() {
        assert_eq!(normalize_rules_path(""), CUSTOM_RULES);
        assert_eq!(normalize_rules_path(LEGACY_RULES), CUSTOM_RULES);
        assert_eq!(normalize_rules_path("/tmp/pick.txt"), "/tmp/pick.txt");
    }

    #[test]
    fn handle_checks_token_and_method() {
        let (a, path) = tmp_assistant("handle");
        let (code, body) = a.handle("GET", "tok", b"");
        assert_eq!(code, 403);
        assert!(body.contains("method"));
        let (code, _) = a.handle("POST", "bad", b"{}");
        assert_eq!(code, 403);
        let (code, body) = a.handle("POST", "tok", br#"{"action":"add","rule":"||x.example^"}"#);
        assert_eq!(code, 200);
        assert!(body.contains("\"ok\":true"));
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("||x.example^"));
        let (code, _) = a.handle("POST", "tok", br#"{"action":"add","rule":"nonsense"}"#);
        assert_eq!(code, 400);
        let _ = std::fs::remove_file(&path);
    }
}
