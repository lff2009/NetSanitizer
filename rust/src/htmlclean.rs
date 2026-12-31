//! 服务端 HTML 物理净化：只接受 Go 侧筛过的“简单强广告选择器”。
//!
//! 这里使用 lol_html 做单遍流式解析。选择器由 Go 的 `CSSRemoveSelectors`
//! 提供，已经排除了 `:has`、`:contains`、组合器、骨架选择器。复杂选择器
//! 继续留在 CSS 注入 / scriptlet 层，`$$` 规则继续由 Go 全量 DOM 兜底。

use std::borrow::Cow;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use encoding_rs::{Encoding, BIG5, GB18030, GBK};
use lol_html::{element, HtmlRewriter, Settings};

pub const MAX_SELECTORS: usize = 600;
pub const MAX_REMOVED: usize = 256;
pub const MAX_BODY: usize = 4 * 1024 * 1024;

#[derive(Debug)]
pub struct CleanResult {
    pub body: Vec<u8>,
    pub removed: usize,
    pub changed: bool,
    pub aborted: Option<String>,
}

fn abort(reason: &str, input: &[u8], removed: usize) -> CleanResult {
    CleanResult {
        body: input.to_vec(),
        removed,
        changed: false,
        aborted: Some(reason.to_string()),
    }
}

/// 从页面头部嗅探 legacy 编码（GBK/GB2312/GB18030/Big5）。
///
/// 侧车拿不到 HTTP 头，只能看页面自己声明的 `<meta charset>`。返回 None 表示
/// 页面没声明或声明的不是这两类中文编码——那种情况仍按“非 UTF-8，整页放弃”处理，
/// 不做猜测，避免把 Shift-JIS、EUC-KR 之类误当 GBK 解成乱码。
fn sniff_legacy_encoding(html: &[u8]) -> Option<&'static Encoding> {
    let head = &html[..html.len().min(4096)];
    let lower: Vec<u8> = head.to_ascii_lowercase();
    let mut i = 0usize;
    while let Some(pos) = find(&lower[i..], b"charset") {
        let mut j = i + pos + 7;
        // 跳过 = 与空白/引号
        while j < lower.len() && matches!(lower[j], b'=' | b'"' | b'\'' | b' ' | b'\t') {
            j += 1;
        }
        let start = j;
        while j < lower.len() && (lower[j].is_ascii_alphanumeric() || lower[j] == b'-' || lower[j] == b'_') {
            j += 1;
        }
        let name = &lower[start..j];
        let enc = match name {
            b"gbk" | b"gb2312" | b"gb_2312" | b"x-gbk" | b"cp936" => Some(GBK),
            b"gb18030" => Some(GB18030),
            b"big5" | b"big-5" | b"big5-hkscs" | b"cn-big5" => Some(BIG5),
            _ => None,
        };
        if enc.is_some() {
            return enc;
        }
        i = j.max(i + 1);
    }
    None
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// 对一段完整 HTML 做单遍删除。输入来自 Go 已解压、已限长的 body。
pub fn clean(html: &[u8], selectors: &[String]) -> CleanResult {
    if html.is_empty() || html.len() > MAX_BODY || selectors.is_empty() {
        return CleanResult {
            body: html.to_vec(),
            removed: 0,
            changed: false,
            aborted: None,
        };
    }

    // 编码判定：
    // - UTF-8：原样处理。
    // - 页头声明 GBK/GB2312/GB18030/Big5：先解成 UTF-8 处理，改完再按原编码写回。
    //   以前这类页面一律 abort("non_utf8_page") 整页放弃，导致 pconline、
    //   卡饭这类 GBK 老站的广告一个都净化不掉。
    // - 其它非 UTF-8（Shift-JIS、EUC-KR、纯二进制等）：仍然放弃，避免猜错编码
    //   把整页中文变成乱码。
    let mut legacy: Option<&'static Encoding> = None;
    let src: Cow<str> = match std::str::from_utf8(html) {
        Ok(s) => Cow::Borrowed(s),
        Err(_) => match sniff_legacy_encoding(html) {
            Some(enc) => {
                let (decoded, _, had_errors) = enc.decode(html);
                if had_errors {
                    return abort("non_utf8_page", html, 0);
                }
                legacy = Some(enc);
                decoded
            }
            None => return abort("non_utf8_page", html, 0),
        },
    };
    let src_bytes = src.as_bytes();

    let removed = Arc::new(AtomicUsize::new(0));
    let mut settings = Settings::new();
    let mut used = 0usize;

    for sel in selectors.iter().take(MAX_SELECTORS) {
        let sel = sel.trim();
        if sel.is_empty() || sel.len() > 512 {
            continue;
        }
        if sel.parse::<lol_html::Selector>().is_err() {
            continue;
        }
        let counter = Arc::clone(&removed);
        let sel = sel.to_string();
        settings = settings.append_element_content_handler(element!(sel.as_str(), move |el| {
            if !el.removed() {
                el.remove();
                counter.fetch_add(1, Ordering::Relaxed);
            }
            Ok(())
        }));
        used += 1;
    }

    if used == 0 {
        return CleanResult {
            body: html.to_vec(),
            removed: 0,
            changed: false,
            aborted: None,
        };
    }

    let mut output = Vec::with_capacity(src_bytes.len());
    {
        let mut rewriter = HtmlRewriter::new(settings, |c: &[u8]| {
            output.extend_from_slice(c);
        });
        if rewriter.write(src_bytes).is_err() {
            return abort("rewriter_write_failed", html, 0);
        }
        if rewriter.end().is_err() {
            return abort("rewriter_end_failed", html, 0);
        }
    }

    let n = removed.load(Ordering::Relaxed);
    if n == 0 {
        return CleanResult {
            body: html.to_vec(),
            removed: 0,
            changed: false,
            aborted: None,
        };
    }
    // 与 Go 现有安全闸保持同一口径：删得太多就整页放弃。
    if n > MAX_REMOVED {
        return abort("removed_limit", html, n);
    }
    // 短页面删掉两个广告节点就可能缩水一半，按 1/2 判断会误杀正常净化。
    // 这里只拦“整页几乎被删空”的极端情况；常规广告块即使占比很高也允许。
    if output.len() < src_bytes.len() / 8 {
        return abort("body_shrink", html, n);
    }
    // 原文是 GBK/Big5：把改好的 UTF-8 重新编回原编码。
    // 只要有一处字符无法用原编码表示，就整页放弃，绝不输出半截乱码。
    if let Some(enc) = legacy {
        let text = match String::from_utf8(output) {
            Ok(t) => t,
            Err(_) => return abort("reencode_utf8_broken", html, n),
        };
        let (bytes, _, had_errors) = enc.encode(&text);
        if had_errors {
            return abort("reencode_failed", html, n);
        }
        return CleanResult {
            body: bytes.into_owned(),
            removed: n,
            changed: true,
            aborted: None,
        };
    }

    CleanResult {
        body: output,
        removed: n,
        changed: true,
        aborted: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removes_simple_ad_nodes() {
        let html = br#"<html><body><div class="ad-banner">ad</div><p>keep</p></body></html>"#;
        let r = clean(html, &[".ad-banner".to_string()]);
        assert!(r.changed);
        assert_eq!(r.removed, 1);
        assert!(!String::from_utf8_lossy(&r.body).contains("ad-banner"));
        assert!(String::from_utf8_lossy(&r.body).contains("<p>keep</p>"));
    }

    #[test]
    fn keeps_page_when_selector_invalid() {
        let html = b"<html><body><p>keep</p></body></html>";
        let r = clean(html, &[":has(.ad)".to_string()]);
        assert!(!r.changed);
        assert_eq!(r.body, html);
    }

    #[test]
    fn removes_short_page_ads_without_body_shrink_abort() {
        let html = br#"<html><body><p>keep</p><div class="ads">ad</div><script>x</script></body></html>"#;
        let r = clean(html, &[".ads".to_string(), "script".to_string()]);
        assert!(r.changed, "short page should not abort: {:?}", r.aborted);
        assert_eq!(r.removed, 2);
        assert!(String::from_utf8_lossy(&r.body).contains("<p>keep</p>"));
    }

    // GBK 页面：以前整页 abort，现在解成 UTF-8 净化后再编回 GBK。
    #[test]
    fn cleans_gbk_page_and_keeps_encoding() {
        let html = "<html><head><meta charset=\"gbk\"></head><body>\
<div class=\"ad-box\">广告位</div><p>正文保留</p></body></html>";
        let (gbk, _, err) = encoding_rs::GBK.encode(html);
        assert!(!err);
        let r = clean(&gbk, &[".ad-box".to_string()]);
        assert!(r.changed, "gbk page should be cleaned: {:?}", r.aborted);
        assert_eq!(r.removed, 1);
        // 输出必须仍是 GBK：用 GBK 解回来，广告节点消失、正文还在。
        let (back, _, had) = encoding_rs::GBK.decode(&r.body);
        assert!(!had);
        assert!(!back.contains("ad-box"));
        assert!(back.contains("正文保留"));
    }

    // 没有声明编码的非 UTF-8 页面仍然整页放弃，不猜编码。
    #[test]
    fn keeps_aborting_undeclared_non_utf8() {
        let bytes: Vec<u8> = vec![0xff, 0xfe, 0x00, 0x41, 0x42, 0x43];
        let r = clean(&bytes, &[".ad".to_string()]);
        assert!(!r.changed);
        assert_eq!(r.aborted.as_deref(), Some("non_utf8_page"));
        assert_eq!(r.body, bytes);
    }

    #[test]
    fn aborts_when_too_many_nodes_removed() {
        let mut html = String::from("<html><body>");
        for _ in 0..300 {
            html.push_str("<div class=\"ad\"></div>");
        }
        html.push_str("</body></html>");
        let r = clean(html.as_bytes(), &[".ad".to_string()]);
        assert!(!r.changed);
        assert_eq!(r.removed, 300);
        assert_eq!(r.aborted.as_deref(), Some("removed_limit"));
    }
}
