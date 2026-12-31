use regex::Regex;
use std::sync::Arc;

/// 单条 `$hls` 规则：`/regexp/i` 或 URL 通配模式。
/// `tags=true` 时匹配清单里的 `#` 标签行，否则匹配分片 URL。
#[derive(Clone, Debug)]
pub struct HlsRule {
    pub spec: String,
    pub tags: bool,
    re: Option<Arc<Regex>>,
}

impl HlsRule {
    pub fn parse(v: &str) -> Option<Self> {
        let v = v.trim();
        if v.is_empty() {
            return None;
        }
        if v.starts_with('/') {
            let end = v
                .char_indices()
                .rev()
                .find(|(i, c)| *c == '/' && *i > 0)
                .map(|(i, _)| i)?;
            let expr = &v[1..end];
            let flags = v[end + 1..].to_ascii_lowercase();
            let expr = if flags.contains('i') {
                format!("(?i){expr}")
            } else {
                expr.to_string()
            };
            let re = Regex::new(&expr).ok()?;
            return Some(Self {
                spec: v.to_string(),
                tags: flags.contains('t'),
                re: Some(Arc::new(re)),
            });
        }
        // URL 模式：把 ABP 的 *、^、\ 转成正则，然后整体大小写不敏感。
        let mut out = String::from("(?i)");
        let chars: Vec<char> = v.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            match chars[i] {
                '*' => out.push_str(".*"),
                '^' => out.push_str(r"(?:[^\w]|$)"),
                '\\' => {
                    if i + 1 < chars.len() {
                        i += 1;
                        out.push_str(&regex::escape(&chars[i].to_string()));
                    }
                }
                c => out.push_str(&regex::escape(&c.to_string())),
            }
            i += 1;
        }
        let re = Regex::new(&out).ok()?;
        Some(Self {
            spec: v.to_string(),
            tags: false,
            re: Some(Arc::new(re)),
        })
    }

    fn match_url(&self, s: &str) -> bool {
        !self.tags && self.re.as_ref().map(|r| r.is_match(s)).unwrap_or(false)
    }

    fn match_tag(&self, s: &str) -> bool {
        self.tags && self.re.as_ref().map(|r| r.is_match(s)).unwrap_or(false)
    }

    /// DASH 的 MPD 不是逐行文本：规则直接匹配属性值、BaseURL、Representation id 等。
    /// `tags` 在这里没有意义，统一按正则匹配。
    pub fn is_match(&self, s: &str) -> bool {
        self.re.as_ref().map(|r| r.is_match(s)).unwrap_or(false)
    }
}

/// 判断 m3u8 是否为直播清单。
///
/// 规则按 RFC 8216：
/// - 出现 `#EXT-X-ENDLIST`：VOD/已结束，不是直播；
/// - 出现 `#EXT-X-PLAYLIST-TYPE:VOD`：明确声明 VOD，即使缺少 ENDLIST 也按 VOD；
/// - 其余以 `#EXTM3U` 开头的清单：按直播处理，宁可少删广告也不破坏直播。
///
/// 非 m3u8 响应返回 false，调用方仍交给普通过滤器处理。
pub fn is_live_m3u8(body: &[u8]) -> bool {
    let text = String::from_utf8_lossy(body);
    is_live_m3u8_str(&text)
}

/// `is_live_m3u8` 的文本版本，便于独立调用和测试。
pub fn is_live_m3u8_str(text: &str) -> bool {
    let text = text.trim_start_matches('\u{feff}').trim_start();
    if !text.starts_with("#EXTM3U") {
        return false;
    }
    for line in text.lines() {
        let upper = line.trim().to_ascii_uppercase();
        if upper.starts_with("#EXT-X-ENDLIST") {
            return false;
        }
        if let Some(kind) = upper.strip_prefix("#EXT-X-PLAYLIST-TYPE:") {
            if kind.trim() == "VOD" {
                return false;
            }
        }
    }
    true
}

/// 直播安全的 HLS 过滤入口：Live 清单原样返回，VOD 才执行 `$hls` 删除。
/// 独立引擎和 edge 都应优先调用这个函数，而不是直接调用 `filter_hls`。
pub fn filter_hls_vod(body: &[u8], rules: &[HlsRule]) -> (Vec<u8>, usize, bool) {
    if is_live_m3u8(body) {
        return (body.to_vec(), 0, false);
    }
    filter_hls(body, rules)
}

/// 删除命中 `$hls` 规则的清单分片，并连带删除该分片前的 `#EXTINF`。
/// 只处理以 `#EXTM3U` 开头的文本，其他响应原样返回。
pub fn filter_hls(body: &[u8], rules: &[HlsRule]) -> (Vec<u8>, usize, bool) {
    if body.is_empty() || rules.is_empty() {
        return (body.to_vec(), 0, false);
    }
    let text = String::from_utf8_lossy(body);
    if !text.trim_start().starts_with("#EXTM3U") {
        return (body.to_vec(), 0, false);
    }

    let mut out = String::with_capacity(text.len());
    let mut removed = 0usize;
    let mut skip_next = false;

    for line in text.split('\n') {
        let t = line.trim();
        if t.is_empty() {
            out.push_str(line);
            out.push('\n');
            continue;
        }
        if t.starts_with('#') {
            if rules.iter().any(|r| r.match_tag(t)) {
                removed += 1;
                if t.starts_with("#EXTINF") {
                    skip_next = true;
                }
                continue;
            }
            out.push_str(line);
            out.push('\n');
            continue;
        }

        let mut url_hit = skip_next;
        skip_next = false;
        if !url_hit {
            url_hit = rules.iter().any(|r| r.match_url(t));
        }
        if url_hit {
            removed += 1;
            // 分片前的 #EXTINF 只描述这一个分片，必须一起删。
            let trimmed = out.trim_end_matches('\n');
            if let Some(start) = trimmed.rfind('\n') {
                if trimmed[start + 1..].trim_start().starts_with("#EXTINF") {
                    out.truncate(start + 1);
                }
            } else if trimmed.trim_start().starts_with("#EXTINF") {
                out.clear();
            }
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }

    if removed == 0 {
        return (body.to_vec(), 0, false);
    }
    // split('\n') 会保留末尾空行产生的尾部 '\n'，这里去掉多出来的一行。
    if text.ends_with('\n') && out.ends_with('\n') {
        out.pop();
    }
    (out.into_bytes(), removed, true)
}

// ---------------------------------------------------------------------------
// DASH / MPD
//
// MPD 是 XML，不能按 m3u8 的“逐行删除”处理。这里用 roxmltree 解析出
// Period / AdaptationSet 的原始字节范围，再按范围裁剪原文，未命中的节点
// 连同注释、命名空间和空白都保持原样。
// ---------------------------------------------------------------------------

fn node_texts(node: roxmltree::Node<'_, '_>) -> Vec<String> {
    let mut out = Vec::new();
    for n in node.descendants().filter(|n| n.is_element()) {
        for a in n.attributes() {
            out.push(a.value().to_string());
        }
        if let Some(t) = n.text() {
            let t = t.trim();
            if !t.is_empty() {
                out.push(t.to_string());
            }
        }
    }
    out
}

fn any_rule_matches(rules: &[HlsRule], values: &[String]) -> bool {
    rules
        .iter()
        .any(|r| values.iter().any(|v| r.is_match(v)))
}

fn adaptation_is_ad(node: roxmltree::Node<'_, '_>, rules: &[HlsRule]) -> bool {
    if any_rule_matches(rules, &node_texts(node)) {
        return true;
    }

    let mime = node
        .attribute("mimeType")
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if mime.is_empty() || mime.starts_with("video/") || mime.starts_with("audio/") {
        return false;
    }

    // 字幕、隐藏字幕不是广告。先看 Role，再看 MIME 和编解码器，
    // 避免把 text/vtt、ttml、stpp/wvtt 这类正常字幕 AdaptationSet 删掉。
    let mut subtitle_role = false;
    for d in node.descendants().filter(|n| n.is_element()) {
        if d.has_tag_name("Role") {
            let v = d.attribute("value").unwrap_or("").to_ascii_lowercase();
            if v == "subtitle" || v == "caption" || v == "forced-subtitle" {
                subtitle_role = true;
            }
        }
    }
    let codecs = node
        .attribute("codecs")
        .unwrap_or("")
        .to_ascii_lowercase();
    if subtitle_role
        || mime.contains("ttml")
        || mime.contains("vtt")
        || mime.starts_with("text/")
        || codecs.contains("stpp")
        || codecs.contains("wvtt")
    {
        return false;
    }
    true
}

fn period_is_ad(node: roxmltree::Node<'_, '_>, rules: &[HlsRule]) -> bool {
    let mut values = Vec::new();
    for a in node.attributes() {
        values.push(a.value().to_string());
    }
    for d in node.children().filter(|n| n.is_element()) {
        if d.has_tag_name("BaseURL") {
            if let Some(t) = d.text() {
                values.push(t.trim().to_string());
            }
        }
        if d.has_tag_name("EventStream") {
            for a in d.attributes() {
                values.push(a.value().to_string());
            }
        }
    }
    any_rule_matches(rules, &values)
}

/// 过滤 DASH MPD：剔除广告 Period / AdaptationSet，以及 mimeType 明确不是
/// 视频或音频的 AdaptationSet（字幕除外）。没有 XML 或没有可删节点时原样返回。
pub fn filter_mpd(body: &[u8], rules: &[HlsRule]) -> (Vec<u8>, usize, bool) {
    if body.is_empty() {
        return (body.to_vec(), 0, false);
    }
    let text = match std::str::from_utf8(body) {
        Ok(t) => t,
        Err(_) => return (body.to_vec(), 0, false),
    };
    let doc = match roxmltree::Document::parse(text) {
        Ok(d) => d,
        Err(_) => return (body.to_vec(), 0, false),
    };

    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for node in doc.descendants().filter(|n| n.is_element()) {
        if node.has_tag_name("Period") && period_is_ad(node, rules) {
            let r = node.range();
            ranges.push((r.start, r.end));
        } else if node.has_tag_name("AdaptationSet") && adaptation_is_ad(node, rules) {
            let r = node.range();
            ranges.push((r.start, r.end));
        }
    }
    drop(doc);

    if ranges.is_empty() {
        return (body.to_vec(), 0, false);
    }

    // 外层 Period 已整体删除时，内部 AdaptationSet 的范围被覆盖，跳过即可。
    ranges.sort_by_key(|r| r.0);
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(ranges.len());
    for (s, e) in ranges {
        if let Some(last) = merged.last_mut() {
            if s < last.1 {
                if e > last.1 {
                    last.1 = e;
                }
                continue;
            }
        }
        merged.push((s, e));
    }

    let mut out = String::with_capacity(text.len());
    let mut pos = 0usize;
    let mut removed = 0usize;
    for (s, e) in merged {
        if s < pos || e > text.len() || s >= e {
            continue;
        }
        out.push_str(&text[pos..s]);
        pos = e;
        removed += 1;
    }
    out.push_str(&text[pos..]);
    if removed == 0 || out.as_str() == text {
        return (body.to_vec(), 0, false);
    }
    (out.into_bytes(), removed, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removes_matching_segment_and_extinf() {
        let rules = vec![HlsRule::parse("/adsegment/i").unwrap()];
        let body = b"#EXTM3U\n#EXTINF:10,\nhttps://cdn.example/a.mp4\n#EXTINF:10,\nhttps://cdn.example/adsegment-1.ts\n#EXTINF:10,\nhttps://cdn.example/b.mp4\n";
        let (out, removed, changed) = filter_hls(body, &rules);
        assert!(changed);
        assert_eq!(removed, 1);
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains("adsegment-1.ts"));
        assert_eq!(text.matches("#EXTINF").count(), 2);
    }

    #[test]
    fn keeps_non_m3u8_body() {
        let rules = vec![HlsRule::parse("/ad/i").unwrap()];
        let body = b"<html>ad</html>";
        let (out, removed, changed) = filter_hls(body, &rules);
        assert!(!changed);
        assert_eq!(removed, 0);
        assert_eq!(out, body);
    }

    #[test]
    fn tag_rule_does_not_eat_next_segment() {
        let rules = vec![HlsRule::parse("/EXT-X-KEY/t").unwrap()];
        let body = b"#EXTM3U\n#EXT-X-KEY:METHOD=AES-128,URI=\"k\"\n#EXTINF:10,\nhttps://cdn/a.ts\n";
        let (out, _, changed) = filter_hls(body, &rules);
        assert!(changed);
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains("#EXT-X-KEY"));
        assert!(text.contains("a.ts"));
        assert!(text.contains("#EXTINF"));
    }

    #[test]
    fn detects_live_and_vod() {
        let live = b"#EXTM3U\n#EXT-X-TARGETDURATION:6\n#EXTINF:6,\nseg1.ts\n";
        assert!(is_live_m3u8(live));
        assert!(is_live_m3u8_str("#EXTM3U\n#EXT-X-MEDIA-SEQUENCE:1\n"));

        let vod = b"#EXTM3U\n#EXT-X-ENDLIST\n";
        assert!(!is_live_m3u8(vod));

        let vod_type = b"#EXTM3U\n#EXT-X-PLAYLIST-TYPE:VOD\n#EXTINF:6,\nseg.ts\n";
        assert!(!is_live_m3u8(vod_type));

        assert!(!is_live_m3u8(b"<html></html>"));
    }

    #[test]
    fn live_list_is_not_rewritten() {
        let rules = vec![HlsRule::parse("/ads/i").unwrap()];
        let live = b"#EXTM3U\n#EXTINF:6,\nhttps://cdn.example/ads/seg1.ts\n";
        let (out, removed, changed) = filter_hls_vod(live, &rules);
        assert_eq!(removed, 0);
        assert!(!changed);
        assert_eq!(out.as_slice(), live.as_slice());
    }

    #[test]
    fn vod_list_is_rewritten() {
        let rules = vec![HlsRule::parse("/ads/i").unwrap()];
        let vod = b"#EXTM3U\n#EXTINF:6,\nhttps://cdn.example/ads/seg1.ts\n#EXT-X-ENDLIST\n";
        let (out, removed, changed) = filter_hls_vod(vod, &rules);
        assert!(changed);
        assert_eq!(removed, 1);
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains("ads/seg1.ts"));
        assert!(text.contains("#EXT-X-ENDLIST"));
    }

    const MPD: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" type="static" mediaPresentationDuration="PT10S">
  <Period id="p0">
    <AdaptationSet mimeType="video/mp4" id="video">
      <Representation id="v1" bandwidth="1000000" codecs="avc1.4d401f"/>
    </AdaptationSet>
    <AdaptationSet mimeType="application/mp4" id="ad">
      <Representation id="ad1" bandwidth="800000" codecs="avc1.4d401f"/>
    </AdaptationSet>
    <AdaptationSet mimeType="text/vtt" id="sub">
      <Role schemeIdUri="urn:mpeg:dash:role:2011" value="subtitle"/>
      <Representation id="s1" bandwidth="1000"/>
    </AdaptationSet>
  </Period>
</MPD>"#;

    #[test]
    fn mpd_removes_non_audio_video_adaptation_set() {
        let rules = vec![HlsRule::parse("/this-will-not-match/i").unwrap()];
        let (out, removed, changed) = filter_mpd(MPD.as_bytes(), &rules);
        assert!(changed);
        assert_eq!(removed, 1);
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains("mimeType=\"application/mp4\""));
        assert!(text.contains("mimeType=\"video/mp4\""));
        assert!(text.contains("mimeType=\"text/vtt\""));
        assert!(text.contains("<?xml"));
        assert!(text.contains("urn:mpeg:dash:schema:mpd:2011"));
    }

    #[test]
    fn mpd_rule_removes_period_by_id() {
        let rules = vec![HlsRule::parse("/^ad$/i").unwrap()];
        let body = br#"<MPD><Period id="ad"><AdaptationSet mimeType="video/mp4"/></Period><Period id="main"><AdaptationSet mimeType="video/mp4"/></Period></MPD>"#;
        let (out, removed, changed) = filter_mpd(body, &rules);
        assert!(changed);
        assert_eq!(removed, 1);
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains("id=\"ad\""));
        assert!(text.contains("id=\"main\""));
    }

    #[test]
    fn mpd_invalid_xml_is_unchanged() {
        let rules = vec![HlsRule::parse("/ad/i").unwrap()];
        let body = b"<MPD><Period id=\"ad\">";
        let (out, removed, changed) = filter_mpd(body, &rules);
        assert!(!changed);
        assert_eq!(removed, 0);
        assert_eq!(out, body);
    }
}
