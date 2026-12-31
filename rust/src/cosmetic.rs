//! 元素隐藏规则：`##` / `#@#` / `#?#` 与 `#$#` 自定义 CSS。
//! 与 Go 版一致，只接受能被浏览器直接执行的静态 CSS 选择器；
//! scriptlet/过程式伪类整条跳过，避免把整段 CSS 弄坏。

use std::sync::Arc;

use ahash::{AHashMap as HashMap, AHashSet as HashSet};

use crate::network::is_domain;
use crate::network::host_suffixes;
use crate::network::suffix_hit;

const MAX_GENERIC_CSS: usize = 1200;
const MAX_SELECTOR_LEN: usize = 512;
const MAX_GENERIC_KB: usize = 48;

const EXT_CSS_RUNTIME: &str = r#"var X={contains:1,"has-text":1,"-abp-contains":1,xpath:1,"matches-css":1,"matches-css-before":1,"matches-css-after":1,"-abp-properties":1,style:1,remove:1,upward:1,"nth-ancestor":1,"min-text-length":1,"remove-attr":1,"remove-class":1,"watch-attr":1,if:1,"if-not":1,"-abp-has":1};
function rp(s,j){var d=0,q=0,a="";for(var k=j;k<s.length;k++){var c=s[k];if(q){a+=c;if(c===q&&s[k-1]!=="\\")q=0;continue}if(c==="'"||c==='"'){q=c;a+=c;continue}if(c==="("){d++;if(d===1)continue;a+=c;continue}if(c===")"){d--;if(d===0)return{a:a,e:k+1};a+=c;continue}a+=c}return{a:a,e:s.length}}
function ps(s){var b="",out=[],on=0,i=0;while(i<s.length){var c=s[i];if(c==="["){var d=1,j=i+1;while(j<s.length&&d){if(s[j]==="[")d++;else if(s[j]==="]")d--;j++}i=j;continue}if(c===":"){var m=/^:([\w-]+)/.exec(s.slice(i));if(m){var n=m[1].toLowerCase(),j=i+m[0].length,a="";if(s[j]==="("){var r=rp(s,j);a=r.a;j=r.e}if(X[n]){if(!on){b=s.slice(0,i);on=1}out.push({n:n,a:a});i=j;continue}if(on)return null;if(s[j]==="("){var r2=rp(s,j);i=r2.e;continue}i=j;continue}}i++}return{b:b,p:out}}
function tx(e){return(e.textContent||"").replace(/\s+/g," ")}
function mc(e,p,a){var i=a.indexOf(":");if(i<0)return false;var k=a.slice(0,i).trim(),v=a.slice(i+1).trim(),st=getComputedStyle(e,p);var got=(st[k]||st.getPropertyValue(k)||"").trim();if(v.charAt(0)==="/"){try{return new RegExp(v.slice(1,-1)).test(got)}catch(x){return false}}return got===v}
function uniq(a){var o=[];for(var i=0;i<a.length;i++)if(a.indexOf(a[i])===i)o.push(a[i]);return o}
function run(r){var q=ps(r.s);if(!q)return;var els,i,st={style:r.v||"",act:0,rem:0};if(/^\s*remove\s*:\s*true/i.test(st.style)){st.rem=1;st.style=""}
if(!q.b&&q.p.length&&q.p[0].n==="xpath"){try{var xr=document.evaluate(q.p[0].a,document,null,XPathResult.ORDERED_NODE_SNAPSHOT_TYPE,null),xx=[];for(i=0;i<xr.snapshotLength;i++){var nd=xr.snapshotItem(i);if(nd&&nd.nodeType===1)xx.push(nd)}els=xx;q.p=q.p.slice(1)}catch(e){return}}
else{var bsel=q.b;if(!bsel)return;try{els=[].slice.call(document.querySelectorAll(bsel))}catch(e){return}}
for(i=0;i<q.p.length;i++){var p=q.p[i],n=p.n,a=p.a;
if(n==="contains"||n==="has-text"||n==="-abp-contains"){els=els.filter(function(e){return tx(e).indexOf(a)>=0})}
else if(n==="-abp-has"){els=els.filter(function(e){try{return !!e.querySelector(a)}catch(x){return false}})}
else if(n==="xpath"){var nx=[];for(var k=0;k<els.length;k++){try{var xr2=document.evaluate(a,els[k],null,XPathResult.ORDERED_NODE_SNAPSHOT_TYPE,null);for(var z=0;z<xr2.snapshotLength;z++){var n2=xr2.snapshotItem(z);if(n2&&n2.nodeType===1)nx.push(n2)}}catch(x){}}els=uniq(nx)}
else if(n==="matches-css"||n==="-abp-properties"){els=els.filter(function(e){return mc(e,null,a)})}
else if(n==="matches-css-before"){els=els.filter(function(e){return mc(e,"::before",a)})}
else if(n==="matches-css-after"){els=els.filter(function(e){return mc(e,"::after",a)})}
else if(n==="style"){st.style=(st.style?st.style+";":"")+a;st.act=1}
else if(n==="remove"){st.rem=1;st.act=1}
else if(n==="upward"||n==="nth-ancestor"){var up=parseInt(a,10)||1;els=uniq(els.map(function(e){var x=e;while(up-- >0&&x)x=x.parentElement;return x}).filter(Boolean))}
else if(n==="min-text-length"){var ml=parseInt(a,10)||0;els=els.filter(function(e){return tx(e).length>=ml})}
else if(n==="remove-attr"){var aa=a.split("|");els.forEach(function(e){aa.forEach(function(k){if(k)e.removeAttribute(k)})});st.act=1}
else if(n==="remove-class"){var ac=a.split("|");els.forEach(function(e){ac.forEach(function(k){if(k)e.classList.remove(k)})});st.act=1}
else if(n==="watch-attr"){}
else if(n==="if"||n==="if-not"){return}
else{return}
if(!els.length)return}
if(!els.length)return;
els=els.filter(function(e){return e&&e!==document.documentElement&&e!==document.body&&e!==document.head});
if(!els.length)return;
if(st.rem){els.forEach(function(e){e.remove()});return}
if(st.style){els.forEach(function(e){e.style.cssText=(e.style.cssText?e.style.cssText+";":"")+st.style})}
else if(!st.act){els.forEach(function(e){e.style.setProperty("display","none","important")})}}
function all(){for(var i=0;i<R.length;i++){try{run(R[i])}catch(e){}}}
if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",all,{once:true});
all();setTimeout(all,400);setTimeout(all,1200);setTimeout(all,3000);"#;

const SEPS: &[(&str, bool)] = &[
    ("#@$?#", true),
    ("#$?#", false),
    ("#@$#", true),
    ("#$#", false),
    ("#@%#", true),
    ("#%#", false),
    ("#@?#", true),
    ("#?#", false),
    ("#@#", true),
    ("##", false),
];

#[derive(Debug, Clone)]
struct CssRule {
    sel: String,
    pos: Vec<String>,
    neg: Vec<String>,
}

#[derive(Debug, Clone)]
struct ExtRule {
    sel: String,
    style: String,
}

impl CssRule {
    fn applies(&self, host: &str) -> bool {
        if self.neg.iter().any(|n| suffix_hit(host, n)) {
            return false;
        }
        if self.pos.is_empty() {
            return true;
        }
        self.pos.iter().any(|d| suffix_hit(host, d))
    }
}

#[derive(Debug, Default)]
pub struct CosmeticSet {
    generic: Vec<Arc<CssRule>>,
    by_host: HashMap<String, Vec<Arc<CssRule>>>,
    exc_generic: Vec<Arc<CssRule>>,
    exc_host: HashMap<String, Vec<Arc<CssRule>>>,
    raw_css_generic: Vec<Arc<str>>,
    raw_css_host: HashMap<String, Vec<Arc<str>>>,
    raw_script_generic: Vec<Arc<str>>,
    raw_script_host: HashMap<String, Vec<Arc<str>>>,
    script_generic: Vec<Arc<str>>,
    script_host: HashMap<String, Vec<Arc<str>>>,
    ext_generic: Vec<Arc<ExtRule>>,
    ext_host: HashMap<String, Vec<Arc<ExtRule>>>,
    ext_exc_generic: Vec<Arc<ExtRule>>,
    ext_exc_host: HashMap<String, Vec<Arc<ExtRule>>>,
    css_count: usize,
    ext_count: usize,
    /// 无 pos/neg 条件、非反拦截的通用 CSS 预先拼好，常见 host 直接复用。
    generic_base: Arc<String>,
    generic_base_n: usize,
    generic_base_covers: bool,
    cache: std::sync::Mutex<HashMap<String, (Arc<String>, usize)>>,
    /// 站点专属 CSS 的独立缓存（独立 id 注入用，见 `site_css_for`）。
    site_cache: std::sync::Mutex<HashMap<String, (Arc<String>, usize)>>,
}

pub fn unsafe_page_hide(sel: &str) -> bool {
    let low = sel.trim().to_ascii_lowercase();
    if matches!(
        low.as_str(),
        "html" | "body" | "*" | ":root" | "html, body" | "body, html"
    ) {
        return true;
    }
    let parts: Vec<&str> = low.split('>').map(|s| s.trim()).collect();
    if parts.len() < 2 || !page_container(parts[0]) {
        return false;
    }
    if generic_target(parts[1]) {
        return true;
    }
    if parts.len() >= 3 && generic_target(parts[1]) && generic_target(parts[parts.len() - 1]) {
        return true;
    }
    false
}

fn page_container(s: &str) -> bool {
    let s = s.trim();
    for p in [
        "#content_left", "#content_right", "#results", "#main", "#wrapper",
        "#app", "#root", "#container", ".container", "#__next", "body", "html",
    ] {
        if s == p
            || s.starts_with(&format!("{p} "))
            || s.starts_with(&format!("{p}["))
            || s.starts_with(&format!("{p}:"))
            || s.starts_with(&format!("{p}."))
        {
            return true;
        }
    }
    false
}

fn generic_target(s: &str) -> bool {
    let s = s.trim();
    if s.is_empty() || s == "*" {
        return true;
    }
    let mut base = s;
    for tag in ["div", "tbody", "ul", "li", "section", "main", "article"] {
        if let Some(rest) = base.strip_prefix(tag) {
            base = rest.trim();
            break;
        }
    }
    if base.contains('.')
        || base.contains('#')
        || base.contains("[data-")
        || base.contains(":has(")
    {
        return false;
    }
    true
}

pub fn is_cosmetic_line(line: &str) -> bool {
    if !line.contains('#') {
        return false;
    }
    SEPS.iter().any(|(sep, _)| line.contains(sep))
}

fn valid_selector(sel: &str) -> bool {
    const BAD: &[&str] = &[
        ":has-text",
        ":-abp-",
        ":style(",
        ":remove(",
        ":upward",
        ":xpath",
        ":matches-",
        ":watch-attr",
        "##",
        ":contains(",
        "+js(",
        ":matches-css",
        ":nth-ancestor",
        ":if(",
        ":if-not(",
        ":min-text-length",
        ":remove-attr",
        ":remove-class",
        "\\",
    ];
    let low = sel.to_ascii_lowercase();
    if BAD.iter().any(|b| low.contains(b)) {
        return false;
    }
    !sel.starts_with('^') && !sel.starts_with('!')
}

fn anti_adblock_trigger(sel: &str) -> bool {
    let low = sel.to_ascii_lowercase();
    low.contains("cm.bilibili.com") && !low.contains(":has(")
}

fn parse_hosts(host_part: &str) -> (Vec<String>, Vec<String>) {
    let mut pos = Vec::new();
    let mut neg = Vec::new();
    for d in host_part.split(',') {
        let d = d.trim().to_ascii_lowercase();
        if d.is_empty() || d == "*" {
            continue;
        }
        if let Some(rest) = d.strip_prefix('~') {
            let dd = rest.trim_matches('.');
            if is_domain(dd) {
                neg.push(dd.to_string());
            }
            continue;
        }
        let dd = d.trim_matches('.');
        if is_domain(dd) {
            pos.push(dd.to_string());
        }
    }
    (pos, neg)
}

impl CosmeticSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_line(&mut self, line: &str) -> bool {
        // HTML 过滤（uBO 的 `$$` 删除节点 / `$@$` 例外）：与 Go 的 addHTMLFilter
        // 同口径，由 Go 全量 DOM 兜底。Rust 只消费该行，避免落到网络规则解析
        // 被误计 netCount（这些不是网络规则，是页面节点过滤）。
        if line.contains("$@$") || line.contains("$$") {
            return true;
        }
        if !is_cosmetic_line(line) {
            return false;
        }
        let mut exc = false;
        let mut sep = "";
        let mut idx = 0;
        for (s, e) in SEPS {
            if let Some(i) = line.find(*s) {
                idx = i;
                sep = *s;
                exc = *e;
                break;
            }
        }
        if sep.is_empty() {
            return false;
        }
        let host_part = line[..idx].trim();
        let sel = line[idx + sep.len()..].trim();

        // AdGuard 扩展 CSS：#?# / #@?# 为隐藏，#$?# / #@$?# 可带样式块。
        // 这些选择器含 :contains/:xpath/:matches-css 等浏览器原生 CSS 不支持的
        // 伪类，由注入的轻量 ExtendedCss 运行时在 DOM 上执行。
        if matches!(sep, "#?#" | "#@?#" | "#$?#" | "#@$?#") {
            if sel.is_empty() || sel.len() > 2048 {
                return true;
            }
            let mut rule_sel = sel;
            let mut style = String::new();
            if sep.ends_with("$?#") {
                if let Some(i) = rule_sel.find('{') {
                    let tail = &rule_sel[i + 1..];
                    let end = tail.rfind('}').unwrap_or(tail.len());
                    style = tail[..end].trim().to_string();
                    rule_sel = rule_sel[..i].trim();
                }
            }
            if rule_sel.is_empty()
                || rule_sel.to_ascii_lowercase().contains("</script")
                || style.to_ascii_lowercase().contains("</style")
                || style.len() > 2048
            {
                return true;
            }
            // Go 端没有 `#?#` 的专门 extended 分支：`#?#` 分隔但 selector 是普通
            // CSS 的规则会落到普通 `##` 流程，计入 cssCount（按 display:none 注入）。
            // 这里对齐 Go：`#?#`/`#@?#`（非 $?# 样式块）且 selector 通过
            // valid_selector 时，降级为普通隐藏规则，保证双架构 cssCount 一致、
            // 功能等价（普通选择器无需 ExtendedCss 运行时）且注入更轻。
            if matches!(sep, "#?#" | "#@?#")
                && rule_sel.len() <= MAX_SELECTOR_LEN
                && !rule_sel.contains('{')
                && !rule_sel.contains('}')
                && valid_selector(rule_sel)
            {
                return self.add_hide_rule(host_part, rule_sel, exc);
            }
            let (pos, _) = parse_hosts(host_part);
            self.add_ext(&pos, rule_sel, &style, exc);
            return true;
        }

        // #$# 自定义 CSS；#%# 裸 JS 目前只保存，不默认注入
        if matches!(sep, "#$#" | "#@$#" | "#%#" | "#@%#") {
            if sel.is_empty() || exc {
                return true;
            }
            let (pos, _) = parse_hosts(host_part);
            if sep == "#$#" {
                if sel.len() > 2048 || sel.to_ascii_lowercase().contains("</style") {
                    return true;
                }
                self.add_raw_css(&pos, sel);
            } else if !sel.to_ascii_lowercase().contains("</script") {
                self.add_raw_script(&pos, sel);
            }
            return true;
        }

        if sel.starts_with("+js(") && sel.ends_with(')') {
            let raw = sel[4..sel.len() - 1].trim();
            if raw.is_empty() || exc {
                return true;
            }
            let (pos, _) = parse_hosts(host_part);
            let js: Arc<str> = Arc::from(raw);
            if pos.is_empty() {
                if self.script_generic.len() < 200 {
                    self.script_generic.push(Arc::clone(&js));
                }
            } else {
                for d in pos {
                    self.script_host
                        .entry(d)
                        .or_default()
                        .push(Arc::clone(&js));
                }
            }
            return true;
        }

        if sel.is_empty() || sel.len() > MAX_SELECTOR_LEN {
            return true;
        }
        if sel.contains('{') || sel.contains('}') || !valid_selector(sel) {
            return true;
        }

        self.add_hide_rule(host_part, sel, exc)
    }

    /// 普通元素隐藏规则的收下逻辑：解析 host、构建 CssRule，并累加 css_count。
    /// 与 Go `addCosmetic` 的普通 `##` 分支同口径（generic 计数 + host 展开）。
    fn add_hide_rule(&mut self, host_part: &str, sel: &str, exc: bool) -> bool {
        let (pos, neg) = parse_hosts(host_part);
        let rule = Arc::new(CssRule {
            sel: sel.to_string(),
            pos,
            neg,
        });
        if exc {
            if rule.pos.is_empty() {
                self.exc_generic.push(Arc::clone(&rule));
            } else {
                for d in &rule.pos {
                    self.exc_host
                        .entry(d.clone())
                        .or_default()
                        .push(Arc::clone(&rule));
                }
            }
            return true;
        }
        if rule.pos.is_empty() {
            if self.generic.len() < MAX_GENERIC_CSS {
                self.generic.push(Arc::clone(&rule));
                self.css_count += 1;
            }
        } else {
            for d in &rule.pos {
                self.by_host
                    .entry(d.clone())
                    .or_default()
                    .push(Arc::clone(&rule));
                self.css_count += 1;
            }
        }
        true
    }

    fn add_raw_css(&mut self, pos: &[String], css: &str) {
        if pos.is_empty() {
            if self.raw_css_generic.len() < 300 {
                self.raw_css_generic.push(Arc::from(css));
            }
            return;
        }
        for d in pos {
            let v = self.raw_css_host.entry(d.clone()).or_default();
            if v.len() < 100 {
                v.push(Arc::from(css));
            }
        }
    }

    fn add_raw_script(&mut self, pos: &[String], js: &str) {
        let js: Arc<str> = Arc::from(js);
        if pos.is_empty() {
            if self.raw_script_generic.len() < 100 {
                self.raw_script_generic.push(Arc::clone(&js));
            }
            return;
        }
        for d in pos {
            let v = self.raw_script_host.entry(d.clone()).or_default();
            if v.len() < 100 {
                v.push(Arc::clone(&js));
            }
        }
    }

    fn add_ext(&mut self, pos: &[String], sel: &str, style: &str, exc: bool) {
        let rule = Arc::new(ExtRule { sel: sel.to_string(), style: style.to_string() });
        let mut added = false;
        let mut push = |target: &mut Vec<Arc<ExtRule>>| {
            if target.len() < 2000
                && !target.iter().any(|r| r.sel == rule.sel && r.style == rule.style)
            {
                target.push(Arc::clone(&rule));
                added = true;
            }
        };
        if pos.is_empty() {
            if exc {
                push(&mut self.ext_exc_generic);
            } else {
                push(&mut self.ext_generic);
            }
        } else {
            for d in pos {
                let target = if exc {
                    self.ext_exc_host.entry(d.clone()).or_default()
                } else {
                    self.ext_host.entry(d.clone()).or_default()
                };
                push(target);
            }
        }
        if added && !exc {
            self.ext_count += 1;
        }
    }

    pub fn count(&self) -> usize {
        self.css_count
    }

    fn suffixes(host: &str) -> impl Iterator<Item = &str> {
        host_suffixes(host)
    }

    fn suffix_off(set: &HashSet<String>, host: &str) -> bool {
        Self::suffixes(host).any(|s| set.contains(s))
    }

    /// 在规则全部加载后预拼通用 CSS。绝大多数站点没有排除项，直接复用这块。
    pub fn rebuild_generic(&mut self) {
        let mut base = String::new();
        let mut n = 0usize;
        let mut covers = true;
        let gen_cap = MAX_GENERIC_KB * 1024;
        for r in &self.generic {
            if anti_adblock_trigger(&r.sel) {
                continue;
            }
            if unsafe_page_hide(&r.sel) {
                continue;
            }
            if !r.pos.is_empty() || !r.neg.is_empty() {
                covers = false;
                continue;
            }
            let piece = format!("{}{{display:none!important}}", r.sel);
            if n >= MAX_GENERIC_CSS || base.len() + piece.len() > gen_cap {
                covers = false;
                continue;
            }
            base.push_str(&piece);
            n += 1;
        }
        self.generic_base = Arc::new(base);
        self.generic_base_n = n;
        self.generic_base_covers = covers;
    }

    /// 生成站点 CSS；max_bytes <= 0 时用 1500KB。
    pub fn css_for(
        &self,
        host: &str,
        max_bytes: usize,
        hide_off: &HashSet<String>,
        gen_off: &HashSet<String>,
        spec_off: &HashSet<String>,
    ) -> (Arc<String>, usize) {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        if Self::suffix_off(hide_off, &host) {
            return (Arc::new(String::new()), 0);
        }
        if let Ok(cache) = self.cache.lock() {
            if let Some((css, n)) = cache.get(&host) {
                return (Arc::clone(css), *n);
            }
        }
        let max = if max_bytes == 0 { 1500 * 1024 } else { max_bytes };

        let mut excluded = HashSet::new();
        for r in &self.exc_generic {
            if r.applies(&host) {
                excluded.insert(r.sel.clone());
            }
        }
        for suf in Self::suffixes(&host) {
            if let Some(list) = self.exc_host.get(suf) {
                for r in list {
                    if r.applies(&host) {
                        excluded.insert(r.sel.clone());
                    }
                }
            }
        }

        let mut out = String::new();
        let mut n = 0usize;
        let gen_cap = MAX_GENERIC_KB * 1024;
        if !Self::suffix_off(gen_off, &host) {
            if excluded.is_empty() && self.generic_base_covers {
                out.push_str(&self.generic_base);
                n += self.generic_base_n;
            } else {
                for r in &self.generic {
                    if excluded.contains(&r.sel)
                        || anti_adblock_trigger(&r.sel)
                        || unsafe_page_hide(&r.sel)
                        || !r.applies(&host)
                    {
                        continue;
                    }
                    let piece = format!("{}{{display:none!important}}", r.sel);
                    if out.len() + piece.len() > gen_cap {
                        break;
                    }
                    out.push_str(&piece);
                    n += 1;
                }
            }
        }
        let mut site = Vec::new();
        for suf in Self::suffixes(&host) {
            if let Some(extra) = builtin_cosmetic(&suf) {
                for sel in extra {
                    if !excluded.contains(*sel) && !unsafe_page_hide(sel) {
                        site.push((*sel).to_string());
                    }
                }
            }
        }
        if !Self::suffix_off(spec_off, &host) {
            for suf in Self::suffixes(&host) {
                if let Some(list) = self.by_host.get(suf) {
                    for r in list {
                        if !r.pos.is_empty()
                            && !excluded.contains(&r.sel)
                            && !anti_adblock_trigger(&r.sel)
                            && !unsafe_page_hide(&r.sel)
                            && r.applies(&host)
                        {
                            site.push(r.sel.clone());
                        }
                    }
                }
            }
        }

        for sel in site {
            let piece = format!("{sel}{{display:none!important}}");
            if out.len() + piece.len() > max {
                break;
            }
            out.push_str(&piece);
            n += 1;
        }
        for suf in Self::suffixes(&host) {
            if let Some(list) = self.raw_css_host.get(suf) {
                for raw in list {
                    if out.len() + raw.len() > max {
                        break;
                    }
                    out.push_str(raw);
                    n += 1;
                }
            }
        }
        for raw in &self.raw_css_generic {
            if out.len() + raw.len() > max {
                break;
            }
            out.push_str(raw);
            n += 1;
        }
        if let Ok(mut cache) = self.cache.lock() {
            if cache.len() > 4096 { cache.clear(); }
            let css = Arc::new(out);
            cache.insert(host.clone(), (Arc::clone(&css), n));
            return (css, n);
        }
        (Arc::new(out), n)
    }

    /// 站点专属 CSS：内置站点规则 + 该 host 的 `##` 规则。
    ///
    /// 为什么要单独一份：Go 侧改写主文档时会先注入自己的 `#netsanitizer-inject`，
    /// 那份 CSS 还要过 Go 的 `SanitizeCSS`——名字里没有 ad token 的选择器会被当成
    /// 泛化规则丢掉，只有「内置站点规则白名单」能豁免。B 站这类容器名（
    /// `.recommended-swipe` / `.bili-video-card`）不含 ad 字样，于是站点规则被静默
    /// 丢弃：广告位残留「加载失败」黑块、信息流广告卡与悬浮层都不再隐藏。
    /// 边缘用独立 id 再注入一份站点专属 CSS，绕开那层过滤。
    pub fn site_css_for(
        &self,
        host: &str,
        max_bytes: usize,
        spec_off: &HashSet<String>,
    ) -> (Arc<String>, usize) {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        if let Ok(cache) = self.site_cache.lock() {
            if let Some((css, n)) = cache.get(&host) {
                return (Arc::clone(css), *n);
            }
        }
        let max = if max_bytes == 0 { 256 * 1024 } else { max_bytes };
        let mut excluded = HashSet::new();
        for r in &self.exc_generic {
            if r.applies(&host) {
                excluded.insert(r.sel.clone());
            }
        }
        for suf in Self::suffixes(&host) {
            if let Some(list) = self.exc_host.get(suf) {
                for r in list {
                    if r.applies(&host) {
                        excluded.insert(r.sel.clone());
                    }
                }
            }
        }
        let mut site: Vec<String> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        for suf in Self::suffixes(&host) {
            if let Some(extra) = builtin_cosmetic(&suf) {
                for sel in extra {
                    if excluded.contains(*sel) || unsafe_page_hide(sel) || !seen.insert((*sel).to_string()) {
                        continue;
                    }
                    site.push((*sel).to_string());
                }
            }
        }
        if !Self::suffix_off(spec_off, &host) {
            for suf in Self::suffixes(&host) {
                if let Some(list) = self.by_host.get(suf) {
                    for r in list {
                        if r.pos.is_empty()
                            || excluded.contains(&r.sel)
                            || anti_adblock_trigger(&r.sel)
                            || unsafe_page_hide(&r.sel)
                            || !r.applies(&host)
                            || !seen.insert(r.sel.clone())
                        {
                            continue;
                        }
                        site.push(r.sel.clone());
                    }
                }
            }
        }
        let mut out = String::new();
        let mut n = 0usize;
        for sel in site {
            let piece = format!("{sel}{{display:none!important}}");
            if out.len() + piece.len() > max {
                break;
            }
            out.push_str(&piece);
            n += 1;
        }
        let css = Arc::new(out);
        if let Ok(mut cache) = self.site_cache.lock() {
            if cache.len() > 4096 {
                cache.clear();
            }
            cache.insert(host, (Arc::clone(&css), n));
        }
        (css, n)
    }

    pub fn scriptlet_js(&self, host: &str, max: usize) -> String {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let mut list = self.script_generic.clone();
        for suf in Self::suffixes(&host) {
            if let Some(v) = self.script_host.get(suf) {
                list.extend(v.iter().cloned());
            }
        }
        if list.is_empty() {
            return String::new();
        }
        let mut out = String::from("(function(){try{\n");
        let mut n = 0usize;
        for raw in list {
            if n >= max { break; }
            if let Some(js) = scriptlet_body(&raw) {
                out.push_str("try{");
                out.push_str(&js);
                out.push_str("}catch(e){}\n");
                n += 1;
            }
        }
        out.push_str("}catch(e){}})();");
        if n == 0 { String::new() } else { out }
    }

    /// 扩展 CSS 规则生成页面端运行时。只返回当前 host 适用的规则，
    /// 由同一 host 的 #@?# / #@$?# 精确选择器抵消。
    pub fn extended_js(&self, host: &str, max: usize) -> String {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let mut list: Vec<serde_json::Value> = Vec::new();
        let mut add = |r: &ExtRule| {
            if list.len() >= 300
                || list.iter().any(|v| {
                    v.get("s").and_then(|x| x.as_str()) == Some(r.sel.as_str())
                        && v.get("v").and_then(|x| x.as_str()) == Some(r.style.as_str())
                })
            {
                return;
            }
            list.push(serde_json::json!({"s": r.sel, "v": r.style}));
        };
        for r in &self.ext_generic {
            if !self.ext_exc_generic.iter().any(|e| e.sel == r.sel && e.style == r.style) {
                add(r);
            }
        }
        for suf in Self::suffixes(&host) {
            if let Some(v) = self.ext_host.get(suf) {
                for r in v {
                    let blocked = self.ext_exc_generic.iter().any(|e| e.sel == r.sel && e.style == r.style)
                        || self.ext_exc_host.get(suf).map_or(false, |e| {
                            e.iter().any(|x| x.sel == r.sel && x.style == r.style)
                        });
                    if !blocked {
                        add(r);
                    }
                }
            }
        }
        if list.is_empty() {
            return String::new();
        }
        let data = serde_json::to_string(&list).unwrap_or_else(|_| "[]".into());
        if data.len() + EXT_CSS_RUNTIME.len() + 80 > max {
            return String::new();
        }
        format!("(function(){{try{{var R={data};\n{EXT_CSS_RUNTIME}\n}}catch(e){{}}}})();")
    }

    pub fn extended_count(&self) -> usize {
        self.ext_count
    }

    pub fn raw_script_for(&self, host: &str, max: usize) -> String {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let mut list = self.raw_script_generic.clone();
        for suf in Self::suffixes(&host) {
            if let Some(v) = self.raw_script_host.get(suf) {
                list.extend(v.iter().cloned());
            }
        }
        let mut out = String::new();
        for js in list {
            let piece = format!("try{{(function(){{{js}\n}})()}}catch(e){{}}\n");
            if out.len() + piece.len() > max {
                break;
            }
            out.push_str(&piece);
        }
        out
    }
}

fn builtin_cosmetic(domain: &str) -> Option<&'static [&'static str]> {
    match domain {
        "bilibili.com" => Some(&[
            r#".feed-card:has(.bili-video-card__info--ad)"#,
            r#".bili-feed-card:has(.bili-video-card__info--ad)"#,
            r#".bili-video-card:has(.bili-video-card__info--ad)"#,
            r#".bili-video-card:has(.bili-video-card__info--creative-ad)"#,
            r#".feed-card:has(.bili-video-card__info--creative-ad)"#,
            r#".bili-feed-card:has(.bili-video-card__info--creative-ad)"#,
            r#".floor-single-card:has(.bili-video-card__info--ad)"#,
            r#".video-card-common:has(.bili-video-card__info--ad)"#,
            r#".bili-dyn-ads"#,
            r#".ad-report"#,
            r#".slide_ad"#,
            r#".bili-video-card__wrap.__scale-wrap:has(> a[href^="//cm.bilibili.com"])"#,
            r#".__scale-wrap:has(> a[href^="//cm.bilibili.com"])"#,
            r#".bili-video-card__wrap:has(> a[href^="//cm.bilibili.com"])"#,
            r#".bili-video-card__image:has(a[href^="//cm.bilibili.com"])"#,
            r#".bili-video-card__wrap:has(a[href*="cm.bilibili.com"])"#,
            // 2026-12 首页信息流实测：广告卡没有 info--ad 类，只有右下角“广告”
            // 文字；稳定特征是落地链接带 pbaes 广告追踪或 creative_id。
            r#".feed-card:has(a[href*="track_id=pbaes"])"#,
            r#".bili-feed-card:has(a[href*="track_id=pbaes"])"#,
            r#".feed-card:has(a[href*="creative_id="])"#,
            r#".bili-feed-card:has(a[href*="creative_id="])"#,
            r#".bili-video-card:has(a[href*="track_id=pbaes"])"#,
            r#".bili-video-card:has(a[href*="creative_id="])"#,
            r#"#slide_ad"#,
            r#".gg-floor-module"#,
            r#".adblock-tips"#,
            r#".adblock-tip"#,
            // 广告接口（x/web-show/res/locs、x/vip/ads/materials）被过滤后，B 站
            // 首页右侧推荐楼层会留下一个写着“加载失败”的空壳容器，占掉首屏左侧
            // 一大块位置。这不是内容被误删，而是广告位加载失败后的残留占位，
            // 按内容特征（容器内出现 recommended-swipe-body-error）隐藏整块。
            // 注意：只能命中 .recommended-swipe 这一层；它的祖先
            // .recommended-container_floor-aside 装着整条首页信息流
            // （实测 95 张卡片全在它里面），隐藏祖先会把首页清空。
            r#".recommended-swipe:has(.recommended-swipe-body-error)"#,
            r#".recommended-swipe-body-error"#,
        ]),
        "kafan.cn" => Some(&["#content_top", ".comeing_show_box"]),
        _ => None,
    }
}

fn split_args(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut b = String::new();
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' && chars.peek() == Some(&',') {
            b.push(',');
            chars.next();
            continue;
        }
        if c == ',' {
            out.push(b.trim().to_string());
            b.clear();
            continue;
        }
        b.push(c);
    }
    out.push(b.trim().to_string());
    out
}

fn js_quote(v: &str) -> String {
    serde_json::to_string(v).unwrap_or_else(|_| "\"\"".into())
}

fn js_value(v: &str) -> String {
    match v.to_ascii_lowercase().as_str() {
        "true" => "true".into(),
        "false" => "false".into(),
        "null" => "null".into(),
        "undefined" => "undefined".into(),
        "noopfunc" | "noop" => "function(){}".into(),
        "nooppromiseresolve" => "function(){return Promise.resolve()}".into(),
        "emptyarr" | "[]" => "[]".into(),
        "emptyobj" | "{}" => "{}".into(),
        "emptydataurl" => "data:,".into(),
        _ => {
            if v.len() >= 2 && (v.starts_with('\'') || v.starts_with('"')) {
                return js_quote(v.trim_matches(|c| c == '\'' || c == '"'));
            }
            if v.parse::<f64>().is_ok() { return v.to_string(); }
            js_quote(v)
        }
    }
}

fn js_path(expr: &str) -> (String, String) {
    let mut parts = Vec::new();
    for p in expr.trim().split('.') {
        let p = p.trim();
        if p.is_empty() || p.contains(['"', '\'', '\\', ';']) {
            return ("window".into(), String::new());
        }
        parts.push(js_quote(p));
    }
    if parts.is_empty() {
        return ("window".into(), String::new());
    }
    let last = parts.last().unwrap().clone();
    let pre = if parts.len() > 1 {
        format!("window[{}]", parts[..parts.len()-1].join("]["))
    } else {
        "window".into()
    };
    (pre, last)
}

fn scriptlet_body(raw: &str) -> Option<String> {
    let args = split_args(raw);
    let name = args.first()?.trim().trim_end_matches(".js").to_ascii_lowercase();
    match name.as_str() {
        "set-constant" | "setconstant" => {
            if args.len() < 3 { return None; }
            let (obj, key) = js_path(&args[1]);
            if key.is_empty() { return None; }
            Some(format!("(function(){{var o={obj},k={key},v={};try{{Object.defineProperty(o,k,{{configurable:true,get:function(){{return v}},set:function(nv){{try{{Object.defineProperty(o,k,{{value:nv,writable:true,configurable:true}})}}catch(e){{}}}}}})}}catch(e){{try{{o[k]=v}}catch(e2){{}}}}}})();", js_value(&args[2])))
        }
        "abort-on-property-read" | "aopr" => {
            if args.len() < 2 { return None; }
            let (obj, key) = js_path(&args[1]);
            if key.is_empty() { return None; }
            Some(format!("(function(){{var o={obj},k={key};try{{Object.defineProperty(o,k,{{configurable:false,get:function(){{throw new ReferenceError('netsanitizer')}},set:function(){{}}}})}}catch(e){{}}}})();"))
        }
        "abort-on-property-write" | "aopw" => {
            if args.len() < 2 { return None; }
            let (obj, key) = js_path(&args[1]);
            if key.is_empty() { return None; }
            Some(format!("(function(){{var o={obj},k={key};try{{Object.defineProperty(o,k,{{configurable:false,get:function(){{return undefined}},set:function(){{throw new ReferenceError('netsanitizer')}}}})}}catch(e){{}}}})();"))
        }
        "no-settimeout-if" | "nosettimeout" => {
            if args.len() < 2 { return None; }
            let pat = js_quote(&args[1]);
            Some(format!("(function(){{var n=window.setTimeout;window.setTimeout=function(f,d){{try{{var s=(typeof f==='function')?f.toString():String(f);if(s.indexOf({pat})>=0){{return 0}}}}catch(e){{}}return n.apply(window,arguments)}}}})();"))
        }
        "no-setinterval-if" | "nosetinterval" => {
            if args.len() < 2 { return None; }
            let pat = js_quote(&args[1]);
            Some(format!("(function(){{var n=window.setInterval;window.setInterval=function(f,d){{try{{var s=(typeof f==='function')?f.toString():String(f);if(s.indexOf({pat})>=0){{return 0}}}}catch(e){{}}return n.apply(window,arguments)}}}})();"))
        }
        "prevent-fetch" | "no-fetch-if" => {
            if args.len() < 2 || args[1].is_empty() { return None; }
            let pat = js_quote(&args[1]);
            Some(format!("(function(){{var f=window.fetch;if(!f)return;window.fetch=function(u){{try{{var s=String((u&&u.url)||u);if(s.indexOf({pat})>=0){{return Promise.reject(new TypeError('netsanitizer'))}}}}catch(e){{}}return f.apply(window,arguments)}}}})();"))
        }
        "disable-newtab-links" => Some("(function(){if(window.__adkDNTL)return;window.__adkDNTL=1;try{window.open=function(){return null}}catch(e){}document.addEventListener('click',function(e){try{var a=e.target;while(a&&a.tagName!=='A'){a=a.parentNode}if(a&&a.target&&a.target!=='_self'){a.target='_self'}}catch(x){}},true);})();".to_string()),
        "no-window-open-if" | "nowoif" => {
            if args.len() < 2 { return None; }
            let pat = js_quote(&args[1]);
            Some(format!("(function(){{var n=window.open;window.open=function(){{try{{var s=String(new Error().stack||'');if(s.indexOf({pat})>=0){{return null}}}}catch(e){{}}return n.apply(window,arguments)}}}})();"))
        }
        "addEventListener-defuser" | "aeld" => {
            if args.len() < 2 { return None; }
            let t = js_quote(&args[1]);
            let p = if args.len() > 2 { js_quote(&args[2]) } else { "''".to_string() };
            Some(format!("(function(){{var a=EventTarget.prototype.addEventListener;if(!a)return;EventTarget.prototype.addEventListener=function(t,f){{try{{if(String(t).indexOf({t})>=0&&String(f).indexOf({p})>=0){{return}}}}catch(e){{}}return a.apply(this,arguments)}}}})();"))
        }
        "remove-attr" | "ra" => {
            if args.len() < 2 { return None; }
            let attrs = js_quote(&args[1]);
            let scope = if args.len() > 2 { js_quote(&args[2]) } else { "'*'".to_string() };
            Some(format!("(function(){{if(window.__adkRA)return;window.__adkRA=1;var A={attrs}.split(/[\\s|]+/),S={scope};function go(){{try{{var ns=document.querySelectorAll(S);for(var i=0;i<ns.length;i++){{for(var j=0;j<A.length;j++){{if(A[j])try{{ns[i].removeAttribute(A[j])}}catch(e){{}}}}}}}}catch(e){{}}}}function loop(){{go();if(document.readyState!=='complete')setTimeout(loop,500)}}document.addEventListener('DOMContentLoaded',loop);loop();}})();"))
        }
        "remove-class" | "rc" => {
            if args.len() < 2 { return None; }
            let cls = js_quote(&args[1]);
            let scope = if args.len() > 2 { js_quote(&args[2]) } else { "'*'".to_string() };
            Some(format!("(function(){{if(window.__adkRC)return;window.__adkRC=1;var C={cls}.split(/[\\s|]+/),S={scope};function go(){{try{{var ns=document.querySelectorAll(S);for(var i=0;i<ns.length;i++){{for(var j=0;j<C.length;j++){{if(C[j])try{{ns[i].classList.remove(C[j])}}catch(e){{}}}}}}}}catch(e){{}}}}function loop(){{go();if(document.readyState!=='complete')setTimeout(loop,500)}}document.addEventListener('DOMContentLoaded',loop);loop();}})();"))
        }
        "no-xhr-if" | "noxhr" => {
            if args.len() < 2 { return None; }
            let pat = js_quote(&args[1]);
            Some(format!("(function(){{var o=XMLHttpRequest.prototype.open;XMLHttpRequest.prototype.open=function(m,u){{try{{if(String(u).indexOf({pat})>=0){{return}}}}catch(e){{}}return o.apply(this,arguments)}}}})();"))
        }
        "noeval-if" | "noeval" => {
            if args.len() < 2 { return None; }
            let pat = js_quote(&args[1]);
            Some(format!("(function(){{var e=window.eval;window.eval=function(s){{try{{if(String(s).indexOf({pat})>=0){{return undefined}}}}catch(x){{}}return e.apply(window,arguments)}}}})();"))
        }
        "adjust-settimeout" | "nano-settimeout" | "ads" => {
            if args.len() < 2 { return None; }
            let pat = js_quote(&args[1]);
            let mul = args.get(2).map(|s| s.trim().to_string()).unwrap_or_else(|| "0.5".to_string());
            Some(format!("(function(){{var n=window.setTimeout;window.setTimeout=function(f,d){{try{{var s=(typeof f==='function')?f.toString():String(f);if(s.indexOf({pat})>=0&&d){{arguments[1]=Math.max(0,Math.round(d*({mul})));}}}}catch(e){{}}return n.apply(window,arguments)}}}})();"))
        }
        "adjust-setinterval" | "nano-setinterval" | "asi" => {
            if args.len() < 2 { return None; }
            let pat = js_quote(&args[1]);
            let mul = args.get(2).map(|s| s.trim().to_string()).unwrap_or_else(|| "0.5".to_string());
            Some(format!("(function(){{var n=window.setInterval;window.setInterval=function(f,d){{try{{var s=(typeof f==='function')?f.toString():String(f);if(s.indexOf({pat})>=0&&d){{arguments[1]=Math.max(0,Math.round(d*({mul})));}}}}catch(e){{}}return n.apply(window,arguments)}}}})();"))
        }
        "abort-current-script" | "acis" => {
            if args.len() < 2 { return None; }
            let pat = js_quote(&args[1]);
            Some(format!("(function(){{try{{var d=Object.getOwnPropertyDescriptor(Document.prototype,'currentScript');if(!d||!d.get)return;Object.defineProperty(Document.prototype,'currentScript',{{configurable:true,get:function(){{var s='';try{{throw new Error()}}catch(e){{s=String(e.stack||'')}}if(s.indexOf({pat})>=0){{throw new ReferenceError('netsanitizer')}}return d.get.call(this)}}}})}}catch(e){{}}}})();"))
        }
        _ => None,
    }
}
