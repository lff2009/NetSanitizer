//! 服务端 HTML 语义净化：块级特征判定，**能删就物理删除，删了会带走正文的才 CSS 隐藏**。
//!
//! 与 `htmlclean` 的分工：
//! - `htmlclean` 只吃 Go 侧筛过的简单选择器（`$$` / CSSRemoveSelectors），规则没写就什么都不做；
//! - 本模块不看域名、不依赖规则表，只用块的结构 / 样式 / 文本特征打分，
//!   覆盖「没有对应规则、但明显是广告位」的页面（角标、警示装饰框、iframe 插屏、浮动层）。
//!
//! 三条硬约束（来自产品要求与历史误删教训）：
//! 1. **不用固定域名 / URL 名单判定**，只用结构信号（属性词、内联样式、子元素构成、文本）；
//! 2. 动作优先物理删除，只有会带走正文的块才退化为 `display:none!important`；
//! 3. 只处理 UTF-8 页面（非 UTF-8 一律跳过），避免 lossy 转换把整页中文打成 U+FFFD。

/// 单页处理上限：超过就跳过（路由端单页 CPU 预算有限）。
pub const MAX_BODY: usize = 2 * 1024 * 1024;
/// 单页删除块上限。
pub const MAX_REMOVE: usize = 64;
/// 单页隐藏块上限。
pub const MAX_HIDE: usize = 64;
/// 删除体积上限（百分比）：超过就整页回滚，避免一次判定把页面删塌。
pub const MAX_SHRINK_PCT: usize = 35;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Mode {
    /// 只统计不改写（灰度观察）。
    #[default]
    Shadow,
    /// 真正删除 / 隐藏。
    Enforce,
}

impl Mode {
    pub fn parse(s: &str) -> Mode {
        match s.trim().to_ascii_lowercase().as_str() {
            "enforce" | "block" | "on" | "1" | "true" => Mode::Enforce,
            _ => Mode::Shadow,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Shadow => "shadow",
            Mode::Enforce => "enforce",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Cfg {
    pub mode: Mode,
    /// 达到该分就物理删除。
    pub remove_at: f64,
    /// 达到该分就 CSS 隐藏（低于 remove_at）。
    pub hide_at: f64,
}

impl Default for Cfg {
    fn default() -> Self {
        Cfg {
            mode: Mode::Shadow,
            remove_at: 4.5,
            hide_at: 3.0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act {
    None,
    Remove,
    Hide,
}

#[derive(Debug, Default, Clone)]
pub struct Out {
    pub body: Vec<u8>,
    pub removed: usize,
    pub hidden: usize,
    /// 参与打分的候选块数。
    pub scanned: usize,
    /// 分数越过 hide 阈值的块数。
    pub candidates: usize,
    pub max_score: f64,
    pub top_reason: String,
    pub changed: bool,
    /// 跳过原因：`non-utf8` / `too-large` / `empty` / `overshrink`；空表示正常处理。
    pub skip: String,
}

impl Out {
    fn skipped(reason: &str, html: &[u8]) -> Out {
        Out {
            body: html.to_vec(),
            skip: reason.to_string(),
            ..Default::default()
        }
    }
}

const VOID_TAGS: &[&str] = &[
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source",
    "track", "wbr",
];

/// 内容不解析的原始文本元素：整段原样拷贝，不压栈、不统计。
const RAW_TAGS: &[&str] = &["script", "style", "textarea", "title", "xmp", "noscript"];

/// 允许参与块级判定的标签。正文容器（article/main）不在其中，
/// 但即便出现在候选块内部，也会通过保护信号阻止物理删除。
const CAND_TAGS: &[&str] = &["div", "section", "aside", "ins", "iframe", "center", "figure"];

/// 属性词表：命中即视为“这个块被站点当成广告位在维护”。
/// 这些是**通用广告样式词**，不是域名名单。
/// 强词：单独出现就基本确定是投放位（ads/adsbygoogle/adslot/sponsor…）。
const STRONG_AD_WORDS: &[&str] = &[
    "ads", "advert", "adverts", "advertisement", "advertising", "adsbygoogle", "adsense",
    "adslot", "adunit", "adbox", "adwrap", "adwrapper", "adholder", "adcontainer", "adblock",
    "adarea", "adzone", "adbanner", "sponsor", "sponsored", "promo", "promotion", "promoted",
    "advertorial", "dfp", "gpt", "guanggao", "tuiguang",
];

/// 弱词：单独出现不足以判定，需要与结构信号叠加。
const WEAK_AD_WORDS: &[&str] = &["ad", "adv", "gg", "banner", "advertise"];

/// 复合词前缀：`ad-slot` / `ads_wrap` / `sponsor-box` 这类命名一律按强词计。
const AD_PREFIXES: &[&str] = &[
    "ad-", "ads-", "ad_", "ads_", "adv-", "adv_", "advert", "sponsor", "promo", "guanggao",
    "tuiguang", "dfp-", "gpt-", "adsbygoogle",
];

/// 弹层类属性词：单独不足以判广告，但配合固定定位/高层级就是悬浮广告位。
const LAYER_WORDS: &[&str] = &[
    "popup", "pop-up", "popunder", "pop_under", "overlay", "modal", "lightbox", "mask", "cover",
    "float", "floating", "floater", "sticky", "fixbar", "fixedbar", "interstitial", "splash",
    "guide", "tips", "notice", "alert", "dialog", "toast", "layer",
];

/// 文本层广告词（中英）。
const AD_TEXT_WORDS: &[&str] = &[
    "广告", "推广", "赞助", "合作推广", "立即下载", "点击下载", "扫码下载", "扫码关注", "领取",
    "红包", "advertisement", "sponsored", "promoted", "advert", "buy now", "download now",
];

/// 保护信号：块里出现这些，说明很可能是正文/交互主体，禁止物理删除。
const PROTECT_TAGS: &[&str] = &["article", "main", "video", "audio", "form", "table"];

struct Frame {
    name: String,
    /// 开始标签写入 out 的起始下标（删除时 truncate 到这里）。
    open_out: usize,
    /// 开始标签结束后在 out 中的下标（无 style 时在这里插入属性）。
    tag_end: usize,
    /// 已有 style 属性的值区间（不含引号）。
    style_range: Option<(usize, usize)>,
    /// 开始标签上的属性分。
    score: f64,
    reasons: Vec<String>,
    /// 块内直接文本字节（子块闭合时上卷）。
    text_bytes: usize,
    p_count: usize,
    a_count: usize,
    link_text: usize,
    img_count: usize,
    iframe_count: usize,
    protected: bool,
}

impl Frame {
    fn bubble_into(&self, parent: &mut Frame) {
        parent.text_bytes += self.text_bytes;
        parent.p_count += self.p_count;
        parent.a_count += self.a_count;
        parent.link_text += self.link_text;
        parent.img_count += self.img_count;
        parent.iframe_count += self.iframe_count;
        parent.protected |= self.protected;
    }
}

struct OpenTag {
    name: String,
    attrs: Vec<(String, String)>,
    self_closing: bool,
    /// `>` 之后的下标。
    end: usize,
    /// 标签名结束（含空白前）的下标，插属性用。
    name_end: usize,
    /// style 属性值区间（不含引号）。
    style_range: Option<(usize, usize)>,
}

fn is_alpha(b: u8) -> bool {
    b.is_ascii_alphabetic()
}

fn is_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b':' || b == b'.'
}

/// 解析一个开始标签。返回 None 表示不是有效标签（调用方按文本处理）。
fn parse_open_tag(html: &[u8], start: usize) -> Option<OpenTag> {
    let len = html.len();
    let mut i = start + 1; // 跳过 '<'
    if i >= len || !is_alpha(html[i]) {
        return None;
    }
    let name_start = i;
    while i < len && is_name_byte(html[i]) {
        i += 1;
    }
    let name = String::from_utf8_lossy(&html[name_start..i]).to_ascii_lowercase();
    let name_end = i;
    let mut attrs: Vec<(String, String)> = Vec::new();
    let mut style_range: Option<(usize, usize)> = None;
    let mut self_closing = false;

    loop {
        while i < len && (html[i] == b' ' || html[i] == b'\t' || html[i] == b'\r' || html[i] == b'\n')
        {
            i += 1;
        }
        if i >= len {
            return None;
        }
        if html[i] == b'>' {
            i += 1;
            break;
        }
        if html[i] == b'/' {
            self_closing = true;
            i += 1;
            continue;
        }
        // 属性名
        let k_start = i;
        while i < len
            && !matches!(html[i], b'=' | b'>' | b' ' | b'\t' | b'\r' | b'\n' | b'/')
        {
            i += 1;
        }
        if k_start == i {
            // 非法字符，跳过一个字节避免死循环
            i += 1;
            continue;
        }
        let key = String::from_utf8_lossy(&html[k_start..i]).to_ascii_lowercase();
        while i < len && (html[i] == b' ' || html[i] == b'\t' || html[i] == b'\r' || html[i] == b'\n')
        {
            i += 1;
        }
        let mut value = String::new();
        let mut v_range: Option<(usize, usize)> = None;
        if i < len && html[i] == b'=' {
            i += 1;
            while i < len
                && (html[i] == b' ' || html[i] == b'\t' || html[i] == b'\r' || html[i] == b'\n')
            {
                i += 1;
            }
            if i < len && (html[i] == b'"' || html[i] == b'\'') {
                let quote = html[i];
                i += 1;
                let v_start = i;
                while i < len && html[i] != quote {
                    i += 1;
                }
                value = String::from_utf8_lossy(&html[v_start..i]).to_string();
                v_range = Some((v_start, i));
                if i < len {
                    i += 1; // 跳过收尾引号
                }
            } else {
                let v_start = i;
                while i < len
                    && !matches!(html[i], b'>' | b' ' | b'\t' | b'\r' | b'\n')
                {
                    i += 1;
                }
                value = String::from_utf8_lossy(&html[v_start..i]).to_string();
                v_range = Some((v_start, i));
            }
        }
        if key == "style" {
            style_range = v_range;
        }
        attrs.push((key, value));
    }

    Some(OpenTag {
        name,
        attrs,
        self_closing,
        end: i,
        name_end,
        style_range,
    })
}

/// 解析结束标签名，返回 (name, 结束位置)。
fn parse_close_tag(html: &[u8], start: usize) -> Option<(String, usize)> {
    let len = html.len();
    let mut i = start + 2; // 跳过 "</"
    if i >= len || !is_alpha(html[i]) {
        return None;
    }
    let name_start = i;
    while i < len && is_name_byte(html[i]) {
        i += 1;
    }
    let name = String::from_utf8_lossy(&html[name_start..i]).to_ascii_lowercase();
    while i < len && html[i] != b'>' {
        i += 1;
    }
    if i < len {
        i += 1;
    }
    Some((name, i))
}

fn split_words(s: &str) -> Vec<String> {
    s.split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|w| !w.is_empty())
        .map(|w| w.to_ascii_lowercase())
        .collect()
}

fn contains_word(words: &[String], table: &[&str]) -> Vec<String> {
    let mut hit: Vec<String> = Vec::new();
    for w in words {
        for t in table {
            if w == t {
                if !hit.iter().any(|h| h == t) {
                    hit.push((*t).to_string());
                }
            }
        }
    }
    hit
}

/// 开始标签打分：只看属性和内联样式，不涉及域名/URL。
fn tag_score(tag: &OpenTag) -> (f64, Vec<String>) {
    let mut s = 0.0f64;
    let mut reasons: Vec<String> = Vec::new();
    let mut classes: Vec<String> = Vec::new();
    let mut ids: Vec<String> = Vec::new();
    let mut raw_tokens: Vec<String> = Vec::new();
    let mut inline_style = String::new();
    let mut iframe_w = 0u32;
    let mut iframe_h = 0u32;
    let mut iframe_title = false;
    let mut data_ad = false;
    let mut aria_modal = false;
    let mut role_dialog = false;

    for (k, v) in &tag.attrs {
        match k.as_str() {
            "class" => {
                classes.extend(split_words(v));
                raw_tokens.extend(
                    v.split_whitespace()
                        .map(|t| t.to_ascii_lowercase()),
                );
            }
            "id" => {
                ids.extend(split_words(v));
                if !v.trim().is_empty() {
                    raw_tokens.push(v.trim().to_ascii_lowercase());
                }
            }
            "style" => inline_style = v.to_ascii_lowercase(),
            "width" => iframe_w = v.trim().parse().unwrap_or(0),
            "height" => iframe_h = v.trim().parse().unwrap_or(0),
            "title" => iframe_title = !v.trim().is_empty(),
            "aria-modal" => aria_modal = v.eq_ignore_ascii_case("true"),
            "role" => role_dialog = v.eq_ignore_ascii_case("dialog"),
            _ => {}
        }
        if k.starts_with("data-ad") || k == "data-google-query-id" || k.starts_with("data-dfp") {
            data_ad = true;
        }
    }

    // 强词：精确命中强词表，或原始 token 带广告前缀（ad-slot / ads_wrap / sponsor-box）。
    let mut strong: Vec<String> = contains_word(&classes, STRONG_AD_WORDS);
    for h in contains_word(&ids, STRONG_AD_WORDS) {
        if !strong.contains(&h) {
            strong.push(h);
        }
    }
    for t in &raw_tokens {
        if t.len() > 3 {
            for p in AD_PREFIXES {
                if t.starts_with(p) {
                    if !strong.iter().any(|x| t.contains(x.as_str())) {
                        strong.push(t.clone());
                    }
                    break;
                }
            }
        }
    }
    // 弱词：只统计没被强词覆盖的那部分。
    let mut weak: Vec<String> = Vec::new();
    for h in contains_word(&classes, WEAK_AD_WORDS) {
        if !strong.contains(&h) && !weak.contains(&h) {
            weak.push(h);
        }
    }
    for h in contains_word(&ids, WEAK_AD_WORDS) {
        if !strong.contains(&h) && !weak.contains(&h) {
            weak.push(h);
        }
    }
    if !strong.is_empty() {
        s += 2.5 * strong.len().min(2) as f64;
        reasons.push(format!("强广告词:{}", strong.join("/")));
    }
    if !weak.is_empty() {
        s += 1.2 * weak.len().min(2) as f64;
        reasons.push(format!("弱广告词:{}", weak.join("/")));
    }
    let mut layer_hits = contains_word(&classes, LAYER_WORDS);
    for h in contains_word(&ids, LAYER_WORDS) {
        if !layer_hits.contains(&h) {
            layer_hits.push(h);
        }
    }
    let layer = !layer_hits.is_empty();
    if layer {
        s += 0.8;
        reasons.push(format!("弹层词:{}", layer_hits.join("/")));
    }

    if data_ad {
        // data-ad-slot / data-ad-client / data-google-query-id 是 AdSense/DFP
        // 的标准投放位标记：单独出现就足够判定为广告位（否则大量站点只敢隐藏不敢删）。
        s += 4.2;
        reasons.push("data-ad*".to_string());
    }
    if tag.name == "ins" {
        // <ins class="adsbygoogle"> 是 AdSense 的标准投放位。
        if classes.iter().any(|c| c == "adsbygoogle") {
            s += 4.0;
            reasons.push("ins.adsbygoogle".to_string());
        } else {
            s += 0.5;
        }
    }
    if tag.name == "aside" {
        s += 1.0;
        reasons.push("aside".to_string());
    }

    // 内联样式：固定/吸附定位 + 高层级 = 悬浮广告位的强信号。
    let fixed = inline_style.contains("position:fixed")
        || inline_style.contains("position: fixed")
        || inline_style.contains("position:sticky")
        || inline_style.contains("position: sticky");
    let zindex_high = {
        let mut high = false;
        if let Some(pos) = inline_style.find("z-index") {
            let rest = &inline_style[pos + 7..];
            let num: String = rest
                .chars()
                .skip_while(|c| !c.is_ascii_digit() && *c != '-')
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if let Ok(n) = num.parse::<i64>() {
                high = n >= 1000;
            }
        }
        high
    };
    if fixed {
        s += 1.5;
        reasons.push("position:fixed".to_string());
    }
    if zindex_high {
        s += 1.5;
        reasons.push("z-index>=1000".to_string());
    }
    if fixed && layer {
        s += 1.0;
        reasons.push("悬浮层".to_string());
    }

    // iframe：无标题、尺寸偏大 —— 第三方插屏/悬浮位，强信号直接给到删除线以上。
    if tag.name == "iframe" {
        if !iframe_title && (iframe_w >= 300 || iframe_h >= 250) {
            s += 4.6;
            reasons.push("iframe 插屏".to_string());
        } else if !iframe_title {
            s += 0.8;
        }
    }
    if aria_modal && !role_dialog {
        s += 1.0;
        reasons.push("aria-modal".to_string());
    }

    (s, reasons)
}

/// 文本层打分：广告词、纯链接堆。
fn text_score(text_bytes: usize, sample: &str) -> (f64, Vec<String>) {
    let mut s = 0.0f64;
    let mut reasons: Vec<String> = Vec::new();
    if text_bytes == 0 {
        return (s, reasons);
    }
    let lower = sample.to_ascii_lowercase();
    let mut hits = 0usize;
    for w in AD_TEXT_WORDS {
        if lower.contains(w) {
            hits += 1;
            if hits <= 2 {
                reasons.push(format!("文本:{w}"));
            }
        }
    }
    // 文本广告词是「这个块在喊你下载/领红包」的直接证据，权重给到能单独接近删除线。
    s += 2.5 * hits.min(2) as f64;
    (s, reasons)
}

/// 块闭合时的最终判定。
fn decide(frame: &Frame, text_sample: &str, cfg: &Cfg) -> (Act, f64, Vec<String>) {
    let mut s = frame.score;
    let mut reasons = frame.reasons.clone();
    let text = frame.text_bytes;

    let (ts, tr) = text_score(text, text_sample);
    if ts > 0.0 {
        s += ts;
        reasons.extend(tr);
    }

    // 纯链接堆：块不大、链接多、链接文字占比高 —— 导航/广告位二象性，只给弱分。
    if frame.a_count >= 3 && text > 0 && text < 800 {
        let ratio = (frame.link_text * 100) / text.max(1);
        if ratio >= 60 && frame.img_count == 0 {
            s += 1.2;
            reasons.push(format!("链接堆 {}/{}", frame.a_count, text));
        }
    }
    // 纯图片/iframe 小块：常是角标、贴片。
    if frame.img_count >= 1 && text < 120 && frame.a_count <= 2 && frame.img_count + frame.iframe_count >= 1 {
        s += 0.8;
        reasons.push("图片块".to_string());
    }
    if frame.iframe_count >= 1 && text < 100 {
        s += 1.5;
        reasons.push("iframe 块".to_string());
    }

    // 保护信号：能删才删，删了会带走正文的一律只允许隐藏。
    // 判定只看块自身（含正文标签或文本量够大），不按祖先继承 ——
    // 否则整页都在 body>main 里，广告块永远只能隐藏。
    let mut protect = frame.protected;
    if text >= 800 {
        protect = true;
        reasons.push("长文本".to_string());
    }
    if frame.p_count >= 3 && text >= 200 {
        protect = true;
        reasons.push("多段落".to_string());
    }
    if frame.a_count >= 8 && text >= 400 {
        protect = true;
        reasons.push("导航块".to_string());
    }

    let act = if s >= cfg.remove_at && !protect {
        Act::Remove
    } else if s >= cfg.hide_at || (protect && s >= 2.0) {
        // 保护信号在：物理删除禁用，但分数够就退化隐藏，
        // 保证「删了会带走正文的广告」也照样不可见。
        Act::Hide
    } else {
        Act::None
    };
    (act, s, reasons)
}

struct Insert {
    pos: usize,
    text: &'static str,
}

/// 主入口：扫描并净化一页 HTML。
pub fn scan(html: &[u8], cfg: &Cfg) -> Out {
    if html.is_empty() {
        return Out::skipped("empty", html);
    }
    if html.len() > MAX_BODY {
        return Out::skipped("too-large", html);
    }
    // 非 UTF-8 一律跳过：整页按 lossy 转换会把中文打成 U+FFFD，
    // 响应头 charset 却不变，等于把页面改坏（历史事故，见 non-utf8-page-rewrite 经验）。
    if std::str::from_utf8(html).is_err() {
        return Out::skipped("non-utf8", html);
    }
    let head = String::from_utf8_lossy(&html[..html.len().min(2048)]).to_ascii_lowercase();
    for marker in ["charset=gbk", "charset=\"gbk", "charset=gb2312", "charset=\"gb2312", "charset=big5", "charset=\"big5", "charset=gb18030", "charset=\"gb18030"] {
        if head.contains(marker) {
            return Out::skipped("non-utf8", html);
        }
    }

    let len = html.len();
    let mut out: Vec<u8> = Vec::with_capacity(len + 256);
    let mut stack: Vec<Frame> = Vec::new();
    let mut inserts: Vec<Insert> = Vec::new();
    let mut removed = 0usize;
    let mut hidden = 0usize;
    let mut scanned = 0usize;
    let mut candidates = 0usize;
    let mut max_score = 0.0f64;
    let mut top_reason = String::new();
    let mut i = 0usize;

    while i < len {
        if html[i] != b'<' {
            // 文本段：整段拷贝，并累加到栈顶帧。
            let mut j = i;
            while j < len && html[j] != b'<' {
                j += 1;
            }
            out.extend_from_slice(&html[i..j]);
            if let Some(top) = stack.last_mut() {
                top.text_bytes += j - i;
            }
            i = j;
            continue;
        }
        // 注释 / CDATA / doctype
        if html[i..].starts_with(b"<!--") {
            let end = match find_sub(html, i + 4, b"-->") {
                Some(p) => p + 3,
                None => len,
            };
            out.extend_from_slice(&html[i..end]);
            i = end;
            continue;
        }
        if i + 1 < len && (html[i + 1] == b'!' || html[i + 1] == b'?') {
            let end = match find_byte(html, i + 2, b'>') {
                Some(p) => p + 1,
                None => len,
            };
            out.extend_from_slice(&html[i..end]);
            i = end;
            continue;
        }
        // 结束标签
        if i + 1 < len && html[i + 1] == b'/' {
            let Some((name, end)) = parse_close_tag(html, i) else {
                out.push(html[i]);
                i += 1;
                continue;
            };
            out.extend_from_slice(&html[i..end]);
            if let Some(pos) = stack.iter().rposition(|f| f.name == name) {
                // 先把未显式闭合的内层帧结算（宽松容错），再结算目标帧。
                while stack.len() - 1 > pos {
                    let child = stack.pop().expect("child frame");
                    if CAND_TAGS.contains(&child.name.as_str()) {
                        let sample = text_sample(&out, child.open_out);
                        let (act, score, reasons) = decide(&child, &sample, cfg);
                        scanned += 1;
                        if score > max_score {
                            max_score = score;
                            top_reason = reasons.first().cloned().unwrap_or_default();
                        }
                        if score >= cfg.hide_at {
                            candidates += 1;
                        }
                        apply(act, &child, cfg, &mut out, &mut inserts, &mut removed, &mut hidden);
                    }
                    if let Some(parent) = stack.last_mut() {
                        child.bubble_into(parent);
                    }
                }
                let frame = stack.pop().expect("frame");
                if CAND_TAGS.contains(&frame.name.as_str()) {
                    let sample = text_sample(&out, frame.open_out);
                    let (act, score, reasons) = decide(&frame, &sample, cfg);
                    scanned += 1;
                    if score > max_score {
                        max_score = score;
                        top_reason = reasons.first().cloned().unwrap_or_default();
                    }
                    if score >= cfg.hide_at {
                        candidates += 1;
                    }
                    apply(act, &frame, cfg, &mut out, &mut inserts, &mut removed, &mut hidden);
                }
                if let Some(parent) = stack.last_mut() {
                    frame.bubble_into(parent);
                }
            }
            i = end;
            continue;
        }
        // 开始标签
        let Some(tag) = parse_open_tag(html, i) else {
            out.push(html[i]);
            i += 1;
            continue;
        };
        // 原始文本元素：整段拷贝到闭合，不压栈不统计。
        if RAW_TAGS.contains(&tag.name.as_str()) {
            let open_out = out.len();
            out.extend_from_slice(&html[i..tag.end]);
            let close = find_raw_close(html, tag.end, &tag.name);
            out.extend_from_slice(&html[tag.end..close]);
            i = close;
            let _ = open_out;
            continue;
        }
        // 保护标签：只标记「当前块里包含正文主体」，不向下继承。
        // 继承会把整页（body>main>div…）都标成受保护，导致所有广告块只能隐藏、
        // 永远删不掉——实测 sina 首页 40 个 data-ad 块因此全是 hide。
        let protect_tag = PROTECT_TAGS.contains(&tag.name.as_str());
        if protect_tag {
            if let Some(top) = stack.last_mut() {
                top.protected = true;
            }
        }
        let open_out = out.len();
        out.extend_from_slice(&html[i..tag.end]);
        i = tag.end;

        let is_void = tag.self_closing || VOID_TAGS.contains(&tag.name.as_str());
        if is_void {
            // 空元素：直接给栈帧计数；若本身是候选（iframe/img），单独评估。
            for f in stack.iter_mut() {
                match tag.name.as_str() {
                    "img" => f.img_count += 1,
                    "iframe" => f.iframe_count += 1,
                    _ => {}
                }
            }
            if CAND_TAGS.contains(&tag.name.as_str()) {
                let (s, reasons) = tag_score(&tag);
                let frame = Frame {
                    name: tag.name.clone(),
                    open_out,
                    tag_end: tag.end,
                    style_range: tag.style_range,
                    score: s,
                    reasons,
                    text_bytes: 0,
                    p_count: 0,
                    a_count: 0,
                    link_text: 0,
                    img_count: 0,
                    iframe_count: 0,
                    protected: false,
                };
                let (act, score, rs) = decide(&frame, "", cfg);
                scanned += 1;
                if score > max_score {
                    max_score = score;
                    top_reason = rs.first().cloned().unwrap_or_default();
                }
                if score >= cfg.hide_at {
                    candidates += 1;
                }
                apply(act, &frame, cfg, &mut out, &mut inserts, &mut removed, &mut hidden);
            }
            continue;
        }

        let (s, reasons) = tag_score(&tag);
        let mut frame = Frame {
            name: tag.name.clone(),
            open_out,
            tag_end: tag.end,
            style_range: tag.style_range,
            score: s,
            reasons,
            text_bytes: 0,
            p_count: 0,
            a_count: 0,
            link_text: 0,
            img_count: 0,
            iframe_count: 0,
            protected: false,
        };
        // 子元素计数上卷给父帧（a/p 用于正文与链接密度判断）。
        if let Some(parent) = stack.last_mut() {
            match tag.name.as_str() {
                "a" => parent.a_count += 1,
                "p" => parent.p_count += 1,
                "img" => parent.img_count += 1,
                "iframe" => parent.iframe_count += 1,
                _ => {}
            }
        }
        stack.push(frame);
        if stack.len() > 4096 {
            // 病态页面（上千层未闭合标签）：放弃改写，原样返回。
            return Out::skipped("too-deep", html);
        }
    }

    // 文档结束仍未闭合的帧：只上卷统计，不做删除（避免误删半页）。
    while stack.len() > 1 {
        let child = stack.pop().expect("tail frame");
        if let Some(parent) = stack.last_mut() {
            child.bubble_into(parent);
        }
    }

    if !inserts.is_empty() && cfg.mode == Mode::Enforce {
        // 倒序插入，避免下标位移；落在被删区间里的插入点直接丢弃。
        inserts.sort_by(|a, b| b.pos.cmp(&a.pos));
        for ins in inserts {
            if ins.pos <= out.len() {
                out.splice(ins.pos..ins.pos, ins.text.bytes());
            }
        }
    }

    let changed = cfg.mode == Mode::Enforce && (removed > 0 || hidden > 0);
    if changed && out.len() < len {
        let shrink = (len - out.len()) * 100 / len.max(1);
        // 短页面（内嵌片段、AMP、接口返回的 HTML 片段）删 2 块就可能超 35%，
        // 比例阀只对整页生效；小页面用绝对块数兜底。
        let small_page = len < 8192;
        if shrink > MAX_SHRINK_PCT && (!small_page || removed > 4) {
            return Out {
                body: html.to_vec(),
                removed,
                hidden,
                scanned,
                candidates,
                max_score,
                top_reason,
                changed: false,
                skip: "overshrink".to_string(),
            };
        }
    }

    Out {
        body: out,
        removed,
        hidden,
        scanned,
        candidates,
        max_score,
        top_reason,
        changed,
        skip: String::new(),
    }
}

fn apply(
    act: Act,
    frame: &Frame,
    cfg: &Cfg,
    out: &mut Vec<u8>,
    inserts: &mut Vec<Insert>,
    removed: &mut usize,
    hidden: &mut usize,
) {
    match act {
        Act::None => {}
        Act::Remove => {
            // 物理删除：整块连同子内容一起截断。
            // shadow 模式只记账不改写（灰度观察必须零影响）。
            if *removed >= MAX_REMOVE {
                return;
            }
            if cfg.mode == Mode::Enforce && frame.open_out <= out.len() {
                out.truncate(frame.open_out);
            }
            *removed += 1;
        }
        Act::Hide => {
            if *hidden >= MAX_HIDE {
                return;
            }
            if cfg.mode != Mode::Enforce {
                *hidden += 1;
                return;
            }
            match frame.style_range {
                Some((_, end)) => inserts.push(Insert {
                    pos: end,
                    text: ";display:none!important",
                }),
                None => inserts.push(Insert {
                    pos: frame.tag_end.saturating_sub(if frame.tag_end > 0 { 1 } else { 0 }),
                    text: " style=\"display:none!important\"",
                }),
            }
            *hidden += 1;
        }
    }
}

/// 取块开头之后的一小段文本做广告词判定（块内文本统计已在扫描时累加）。
fn text_sample(out: &[u8], from: usize) -> String {
    if from >= out.len() {
        return String::new();
    }
    let end = (from + 2048).min(out.len());
    String::from_utf8_lossy(&out[from..end]).to_string()
}

fn find_byte(html: &[u8], from: usize, needle: u8) -> Option<usize> {
    let mut i = from;
    while i < html.len() {
        if html[i] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn find_sub(html: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || from >= html.len() {
        return None;
    }
    let mut i = from;
    while i + needle.len() <= html.len() {
        if &html[i..i + needle.len()] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// 找原始文本元素的闭合位置（大小写不敏感），返回 `>` 之后的下标。
fn find_raw_close(html: &[u8], from: usize, name: &str) -> usize {
    let len = html.len();
    let mut i = from;
    let pat = format!("</{name}");
    let pat_bytes = pat.as_bytes();
    while i < len {
        if html[i] == b'<'
            && i + pat_bytes.len() <= len
            && html[i..i + pat_bytes.len()].eq_ignore_ascii_case(pat_bytes)
        {
            return match find_byte(html, i + pat_bytes.len(), b'>') {
                Some(p) => p + 1,
                None => len,
            };
        }
        i += 1;
    }
    len
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enforce() -> Cfg {
        Cfg {
            mode: Mode::Enforce,
            ..Default::default()
        }
    }

    #[test]
    fn removes_ad_container() {
        let html = r#"<html><body><div class="ad-slot banner"><img src="a.png"></div><p>正文正文</p></body></html>"#.as_bytes();
        let r = scan(html, &enforce());
        assert!(r.removed >= 1, "should remove ad slot: {r:?}");
        let s = String::from_utf8_lossy(&r.body);
        assert!(!s.contains("ad-slot"), "ad slot must be gone: {s}");
        assert!(s.contains("正文正文"), "content must stay: {s}");
    }

    #[test]
    fn keeps_article_even_with_ad_words() {
        // article 内的“广告”块：保护信号应阻止物理删除，最多隐藏。
        let html = br#"<html><body><article><div class="ad ad-slot"><p>aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</p><p>bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb</p><p>cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc</p></div></article></body></html>"#;
        let r = scan(html, &enforce());
        assert_eq!(r.removed, 0, "protected block must not be removed: {r:?}");
        assert!(r.hidden >= 1, "should hide instead: {r:?}");
    }

    #[test]
    fn skips_non_utf8() {
        let html = b"<html><meta charset=gbk><body>\xd6\xd0\xce\xc4</body></html>";
        let r = scan(html, &enforce());
        assert_eq!(r.changed, false);
        assert_eq!(r.skip, "non-utf8");
        assert_eq!(r.body, html.to_vec());
    }

    #[test]
    fn shadow_mode_does_not_modify() {
        let html = br#"<html><body><div class="ads ad-slot"><span>x</span></div></body></html>"#;
        let r = scan(html, &Cfg::default());
        assert!(!r.changed);
        assert_eq!(r.body, html.to_vec());
        assert!(r.removed >= 1, "shadow still counts: {r:?}");
    }

    #[test]
    fn fixed_overlay_is_removed() {
        let html = r#"<html><body><div style="position:fixed;z-index:9999" class="popup">扫码下载</div><div id="main">内容</div></body></html>"#.as_bytes();
        let r = scan(html, &enforce());
        assert!(r.removed >= 1, "overlay should be removed: {r:?}");
        let s = String::from_utf8_lossy(&r.body);
        assert!(!s.contains("扫码下载"));
        assert!(s.contains("内容"));
    }

    #[test]
    fn iframe_interstitial_removed() {
        let html = r#"<html><body><iframe width="800" height="600" src="x"></iframe><main>正文</main></body></html>"#.as_bytes();
        let r = scan(html, &enforce());
        assert!(r.removed >= 1, "iframe should be removed: {r:?}");
    }
}
