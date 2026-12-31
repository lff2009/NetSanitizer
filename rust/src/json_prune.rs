//! `$jsonprune` 原生剪枝。
//!
//! AdGuard/AdBlock 的 `$jsonprune=<JSONPath>` 语义是：只对该 URL 响应里的 JSON
//! 按路径删字段（广告配置、`ads` 数组、`player.ad` 之类）。
//! 支持的形式：`$.a.b`、`$.a[*]`、`$.a[*].b`、`$..ads`（`..` 视作一层通配）、
//! 以及省略前导 `$` 的 `a.b`。

use serde_json::Value;

/// 把 JSONPath 拆成逐层片段：`[*]`/`.*`/`..` 统一成 `"*"`，`[n]` 变成 `"n"`。
fn segments(path: &str) -> Vec<String> {
    let mut p = path.trim();
    if let Some(rest) = p.strip_prefix('$') {
        p = rest;
    }
    // `..`（递归下降）先规范化成一层通配 `.*`，避免下面按 '.' 切分时被吞掉。
    let desc = p.replace("..", ".*.");
    let p: &str = &desc;
    let mut norm = String::with_capacity(p.len() + 8);
    let mut chars = p.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '[' => {
                let mut inner = String::new();
                while let Some(&n) = chars.peek() {
                    chars.next();
                    if n == ']' {
                        break;
                    }
                    inner.push(n);
                }
                norm.push('.');
                if inner.trim() == "*" || inner.trim().is_empty() {
                    norm.push('*');
                } else {
                    norm.push_str(inner.trim());
                }
            }
            '.' => norm.push('.'),
            _ => norm.push(c),
        }
    }
    let cleared = norm.trim_matches('.').to_string();
    let mut out = Vec::new();
    for seg in cleared.split('.') {
        let s = seg.trim();
        if s.is_empty() {
            // `..` 递归下降：退化成一层通配，宁可多删一层也不要漏删。
            out.push("*".to_string());
        } else {
            out.push(s.to_string());
        }
    }
    out
}

fn prune_at(v: &mut Value, parts: &[String]) -> bool {
    let Some(head) = parts.first() else {
        return false;
    };
    let head = head.as_str();
    let rest = &parts[1..];
    match v {
        Value::Object(map) => {
            if head == "*" {
                let keys: Vec<String> = map.keys().cloned().collect();
                let mut changed = false;
                for k in keys {
                    if rest.is_empty() {
                        changed |= map.remove(&k).is_some();
                    } else if let Some(child) = map.get_mut(&k) {
                        changed |= prune_at(child, rest);
                    }
                }
                changed
            } else if rest.is_empty() {
                map.remove(head).is_some()
            } else if let Some(child) = map.get_mut(head) {
                prune_at(child, rest)
            } else {
                false
            }
        }
        Value::Array(arr) => {
            let mut changed = false;
            if head == "*" {
                if rest.is_empty() {
                    if !arr.is_empty() {
                        arr.clear();
                        changed = true;
                    }
                } else {
                    for item in arr.iter_mut() {
                        changed |= prune_at(item, rest);
                    }
                }
                return changed;
            }
            if let Ok(idx) = head.parse::<usize>() {
                if rest.is_empty() {
                    if idx < arr.len() {
                        arr.remove(idx);
                        changed = true;
                    }
                } else if let Some(item) = arr.get_mut(idx) {
                    changed |= prune_at(item, rest);
                }
            }
            changed
        }
        _ => false,
    }
}

/// 按 paths 剪枝；返回新 body（没有实际改动时返回 None，避免无谓重写）。
pub fn prune_json_body(body: &[u8], paths: &[String], max_bytes: usize) -> Option<Vec<u8>> {
    if body.is_empty() || body.len() > max_bytes || paths.is_empty() {
        return None;
    }
    let mut value: Value = serde_json::from_slice(body).ok()?;
    let mut changed = false;
    for p in paths {
        let segs = segments(p);
        if segs.is_empty() {
            continue;
        }
        changed |= prune_at(&mut value, &segs);
    }
    if !changed {
        return None;
    }
    serde_json::to_vec(&value).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prune_object_field() {
        let mut v: Value = serde_json::from_str(r#"{"a":{"ad":{"x":1},"keep":2}}"#).unwrap();
        assert!(prune_at(&mut v, &segments("$.a.ad")));
        assert!(v["a"].get("ad").is_none());
        assert_eq!(v["a"]["keep"], 2);
    }

    #[test]
    fn prune_array_items() {
        let body = br#"{"ads":[1,2,3],"keep":{"ads":[9]}}"#;
        let out = prune_json_body(body, &["$.ads[*]".to_string()], 1 << 20).unwrap();
        let v: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["ads"].as_array().unwrap().len(), 0);
        assert!(v["keep"]["ads"].as_array().is_some());
    }

    #[test]
    fn recursive_descent() {
        let body = br#"{"p":{"ads":[{"a":1}],"q":{"ads2":0}}}"#;
        let out = prune_json_body(body, &["$..ads".to_string()], 1 << 20).unwrap();
        let v: Value = serde_json::from_slice(&out).unwrap();
        assert!(v["p"].get("ads").is_none());
    }

    #[test]
    fn no_change_returns_none() {
        assert!(prune_json_body(br#"{"x":1}"#, &["$.y".to_string()], 1 << 20).is_none());
    }
}
