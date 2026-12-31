//! 页面端反拦截（pageguard）的 Rust 实现，与 Go `internal/pageguard` 同口径。
//!
//! 与 Go 的差异只有一处：Go 用 `/tmp/netsanitizer-page-risk.tsv` 让 A/B 两个
//! reuseport 进程共享风险证据；Rust 边缘是单进程多 worker，证据天然共享，
//! 因此不落共享文件，避免每次 HTML 响应都 stat/解析磁盘。

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// 与 Go 侧编译期固定 token 一致：页面脚本上报只需带这个查询参数。
pub const PAGE_TOKEN: &str = "752e0730e521e524a1aba3cf55a538283a2409829484d94d";

const MAX_RECENT: usize = 24;
const DEDUP_SECS: u64 = 60;
const SEEN_MAX: usize = 4096;
const RISK_MAX: usize = 2048;
const ENFORCE_SECS: u64 = 30 * 60;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Event {
    #[serde(rename = "type", default)]
    pub typ: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub dwell_ms: i64,
    #[serde(default)]
    pub count: i64,
    #[serde(default)]
    pub area_pct: i64,
    #[serde(default)]
    pub z: i64,
    #[serde(default)]
    pub mode: String,
}

impl Event {
    /// 端点侧字段校验：区分“无效事件”和“被限流的重复事件”。
    pub fn valid(&self) -> bool {
        let t = self.typ.trim().to_ascii_lowercase();
        let k = self.kind.trim().to_ascii_lowercase();
        !(t.is_empty() || k.is_empty() || self.host.trim().is_empty())
            && matches!(t.as_str(), "anti" | "behavior" | "break")
    }
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct RiskHost {
    pub host: String,
    pub score: i32,
    pub anti: i32,
    pub behavior: i32,
    pub latent: i32,
    pub breaks: i32,
    pub enforce: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub last: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct Stats {
    pub enabled: bool,
    pub anti_enabled: bool,
    pub behavior_enabled: bool,
    pub anti_mode: String,
    pub behavior_mode: String,
    pub events: u64,
    pub anti_hits: u64,
    pub anti_loaders: u64,
    pub anti_globals: u64,
    pub surrogates: u64,
    pub blank_iframes: u64,
    pub behavior_samples: u64,
    pub dom_bursts: u64,
    pub occlusions: u64,
    pub click_ads: u64,
    pub dwell_ads: u64,
    pub page_breaks: u64,
    pub auto_enforce: bool,
    pub enforce_score: i32,
    pub promotions: u64,
    pub risk_hosts: i32,
    pub enforced_hosts: i32,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub risk: Vec<RiskHost>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub recent: Vec<Event>,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub anti: bool,
    pub behavior: bool,
    pub anti_mode: String,
    pub behavior_mode: String,
    pub auto_enforce: bool,
    pub enforce_score: i32,
    pub risk_window: Duration,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            anti: true,
            behavior: true,
            anti_mode: "shadow".into(),
            behavior_mode: "shadow".into(),
            auto_enforce: true,
            enforce_score: 8,
            risk_window: Duration::from_secs(600),
        }
    }
}

impl Config {
    pub fn normalize(mut self) -> Self {
        if self.enforce_score < 3 {
            self.enforce_score = 3;
        }
        if self.enforce_score > 20 {
            self.enforce_score = 20;
        }
        let secs = self.risk_window.as_secs().clamp(60, 3600);
        self.risk_window = Duration::from_secs(secs);
        self.anti_mode = normalize_mode(&self.anti_mode);
        self.behavior_mode = normalize_mode(&self.behavior_mode);
        self
    }
}

fn normalize_mode(mode: &str) -> String {
    match mode.trim().to_ascii_lowercase().as_str() {
        "enforce" => "enforce".into(),
        _ => "shadow".into(),
    }
}

#[derive(Default)]
struct Risk {
    score: i32,
    anti: i32,
    behavior: i32,
    latent: i32,
    breaks: i32,
    enforce: bool,
    until: Option<Instant>,
    last: Option<Instant>,
}

#[derive(Default)]
struct Inner {
    events: u64,
    anti_hits: u64,
    anti_loaders: u64,
    anti_globals: u64,
    surrogates: u64,
    blank_iframes: u64,
    behavior_samples: u64,
    dom_bursts: u64,
    occlusions: u64,
    click_ads: u64,
    dwell_ads: u64,
    page_breaks: u64,
    promotions: u64,
    seen: HashMap<String, Instant>,
    recent: Vec<Event>,
    risk: HashMap<String, Risk>,
}

pub struct Engine {
    cfg: Config,
    inner: Mutex<Inner>,
}

impl Engine {
    pub fn new(cfg: Config) -> Self {
        Self { cfg: cfg.normalize(), inner: Mutex::new(Inner::default()) }
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    pub fn anti_enabled(&self) -> bool {
        self.cfg.anti
    }

    pub fn behavior_enabled(&self) -> bool {
        self.cfg.behavior
    }

    /// 记录一次页面事件。返回 false 表示字段非法或被一分钟去重限流。
    pub fn record(&self, ev: Event) -> bool {
        self.record_at(ev, Instant::now())
    }

    fn record_at(&self, ev: Event, now: Instant) -> bool {
        let mut ev = ev;
        ev.typ = ev.typ.trim().to_ascii_lowercase();
        ev.kind = ev.kind.trim().to_ascii_lowercase();
        ev.host = normalize_host(&ev.host);
        ev.detail = truncate(&ev.detail.trim().to_string(), 80);
        ev.url = truncate(&ev.url.trim().to_string(), 240);
        if ev.typ.is_empty() || ev.kind.is_empty() || ev.host.is_empty() {
            return false;
        }
        if !matches!(ev.typ.as_str(), "anti" | "behavior" | "break") {
            return false;
        }
        ev.count = clamp(ev.count, 0, 10_000);
        ev.area_pct = clamp(ev.area_pct, 0, 100);
        ev.z = clamp(ev.z, 0, 1_000_000);

        let key = format!("{}|{}|{}|{}", ev.host, ev.typ, ev.kind, ev.detail);
        let mut inner = match self.inner.lock() {
            Ok(v) => v,
            Err(p) => p.into_inner(),
        };
        if let Some(last) = inner.seen.get(&key) {
            if now.duration_since(*last) < Duration::from_secs(DEDUP_SECS) {
                return false;
            }
        }
        if inner.seen.len() > SEEN_MAX {
            let stale = Duration::from_secs(600);
            inner.seen.retain(|_, t| now.duration_since(*t) <= stale);
        }
        inner.seen.insert(key, now);

        inner.events += 1;
        match ev.typ.as_str() {
            "anti" => {
                inner.anti_hits += 1;
                match ev.kind.as_str() {
                    "loader" => inner.anti_loaders += 1,
                    "global" => inner.anti_globals += 1,
                    "blank" => inner.blank_iframes += 1,
                    "surrogate" => inner.surrogates += 1,
                    _ => {}
                }
            }
            "behavior" => {
                inner.behavior_samples += 1;
                match ev.kind.as_str() {
                    "dom" => inner.dom_bursts += 1,
                    "occlusion" => inner.occlusions += 1,
                    "click" => inner.click_ads += 1,
                    "dwell" => inner.dwell_ads += 1,
                    _ => {}
                }
            }
            _ => inner.page_breaks += 1,
        }
        let promotion = {
            let window = self.cfg.risk_window;
            let auto = self.cfg.auto_enforce;
            let threshold = self.cfg.enforce_score;
            let r = risk_mut(&mut inner.risk, &ev.host, now, window);
            match ev.typ.as_str() {
                "anti" => {
                    r.anti += 1;
                    r.score += match ev.kind.as_str() {
                        "loader" => 3,
                        "global" | "surrogate" => 2,
                        _ => 1,
                    };
                }
                "behavior" => {
                    r.behavior += 1;
                    let anti_semantic = ev.kind == "occlusion" && {
                        let d = ev.detail.to_ascii_lowercase();
                        d.contains("adblock") || d.contains("anti-ad") || d.contains("cover-invisible")
                    };
                    r.score += if anti_semantic { 4 } else { 1 };
                }
                _ => {
                    r.breaks += 1;
                    r.score -= 4;
                }
            }
            clamp_risk(r, now, auto, threshold)
        };
        if promotion {
            inner.promotions += 1;
        }

        inner.recent.push(ev);
        if inner.recent.len() > MAX_RECENT {
            let drop = inner.recent.len() - MAX_RECENT;
            inner.recent.drain(0..drop);
        }
        true
    }

    /// 潜在特征模型（latent）的喂分入口，对齐 Go `(*Engine).NoteLatent`。
    /// 它只抬高该 host 的风险分并计入 latent 类别，不产生页面事件，
    /// 这样 latent 证据可以和 anti/behavior 交叉凑满“两类证据”的门槛。
    pub fn note_latent(&self, host: &str, score: f64) {
        self.note_latent_at(host, score, Instant::now())
    }

    fn note_latent_at(&self, host: &str, score: f64, now: Instant) {
        let host = normalize_host(host);
        if host.is_empty() {
            return;
        }
        let mut inner = match self.inner.lock() {
            Ok(v) => v,
            Err(p) => p.into_inner(),
        };
        let window = self.cfg.risk_window;
        let r = risk_mut(&mut inner.risk, &host, now, window);
        r.latent += 1;
        r.score += if score >= 0.85 { 3 } else { 2 };
        clamp_risk(r, now, self.cfg.auto_enforce, self.cfg.enforce_score);
    }

    /// 该 host 是否已越过影子模式的及格线（仅影响 surrogate 与 enforce 片段）。
    pub fn should_enforce(&self, host: &str) -> bool {
        let host = normalize_host(host);
        if host.is_empty() {
            return false;
        }
        self.should_enforce_at(&host, Instant::now())
    }

    fn should_enforce_at(&self, host: &str, now: Instant) -> bool {
        let mut inner = match self.inner.lock() {
            Ok(v) => v,
            Err(p) => p.into_inner(),
        };
        if let Some(r) = inner.risk.get(host) {
            if r.enforce && r.until.map(|u| now < u).unwrap_or(false) {
                return true;
            }
        }
        if !self.cfg.auto_enforce {
            return false;
        }
        let threshold = self.cfg.enforce_score;
        let window = self.cfg.risk_window;
        let r = risk_mut(&mut inner.risk, host, now, window);
        let total = r.anti + r.behavior + r.latent;
        if r.score < threshold || total < 3 || categories(r.anti, r.behavior, r.latent) < 2 {
            return false;
        }
        if !r.enforce {
            r.enforce = true;
            r.until = Some(now + Duration::from_secs(ENFORCE_SECS));
            inner.promotions += 1;
            return true;
        }
        true
    }

    pub fn snapshot(&self) -> Stats {
        let mut inner = match self.inner.lock() {
            Ok(v) => v,
            Err(p) => p.into_inner(),
        };
        let mut risk: Vec<RiskHost> = inner
            .risk
            .iter()
            .map(|(host, r)| RiskHost {
                host: host.clone(),
                score: r.score,
                anti: r.anti,
                behavior: r.behavior,
                latent: r.latent,
                breaks: r.breaks,
                enforce: r.enforce,
                last: String::new(),
            })
            .collect();
        risk.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.host.cmp(&b.host)));
        let enforced = risk.iter().filter(|r| r.enforce).count() as i32;
        let hosts = risk.len() as i32;
        risk.truncate(16);
        let mut recent = inner.recent.clone();
        recent.reverse();
        recent.truncate(12);
        if risk.is_empty() {
            // 只保留计数，不输出空数组，status JSON 更小。
        }
        Stats {
            enabled: true,
            anti_enabled: self.cfg.anti,
            behavior_enabled: self.cfg.behavior,
            anti_mode: self.cfg.anti_mode.clone(),
            behavior_mode: self.cfg.behavior_mode.clone(),
            events: inner.events,
            anti_hits: inner.anti_hits,
            anti_loaders: inner.anti_loaders,
            anti_globals: inner.anti_globals,
            surrogates: inner.surrogates,
            blank_iframes: inner.blank_iframes,
            behavior_samples: inner.behavior_samples,
            dom_bursts: inner.dom_bursts,
            occlusions: inner.occlusions,
            click_ads: inner.click_ads,
            dwell_ads: inner.dwell_ads,
            page_breaks: inner.page_breaks,
            auto_enforce: self.cfg.auto_enforce,
            enforce_score: self.cfg.enforce_score,
            promotions: inner.promotions,
            risk_hosts: hosts,
            enforced_hosts: enforced,
            risk,
            recent,
        }
    }

    /// 注入到 HTML 的页面代理脚本；两个引擎都关闭时返回空串。
    pub fn script(&self, host: &str) -> String {
        if !self.cfg.anti && !self.cfg.behavior {
            return String::new();
        }
        let anti = if self.cfg.anti { "1" } else { "0" };
        let behavior = if self.cfg.behavior { "1" } else { "0" };
        let enforce = if self.cfg.anti_mode == "enforce" || self.should_enforce(host) { "1" } else { "0" };
        let js = PAGE_JS
            .replace("__TOKEN__", PAGE_TOKEN)
            .replace("__ANTI__", anti)
            .replace("__BEHAVIOR__", behavior);
        format!("{js}{}", PAGE_ENFORCE_JS.replace("__ENFORCE__", enforce))
    }
}

fn categories(anti: i32, behavior: i32, latent: i32) -> i32 {
    let mut n = 0;
    if anti > 0 {
        n += 1;
    }
    if behavior > 0 {
        n += 1;
    }
    if latent > 0 {
        n += 1;
    }
    n
}

fn risk_mut<'a>(
    risk: &'a mut HashMap<String, Risk>,
    host: &str,
    now: Instant,
    window: Duration,
) -> &'a mut Risk {
    if risk.len() > RISK_MAX {
        let stale = Duration::from_secs(20 * 60);
        risk.retain(|_, r| r.last.map(|t| now.duration_since(t) <= stale).unwrap_or(false));
    }
    let r = risk.entry(host.to_string()).or_default();
    if let Some(last) = r.last {
        // 窗口外的旧证据衰减，避免一次异常永久拉黑；enforce 有效期单独控制。
        if now.duration_since(last) > window {
            r.score = 0;
            r.anti = 0;
            r.behavior = 0;
            r.latent = 0;
            r.breaks = 0;
        }
    }
    if r.enforce && r.until.map(|u| now >= u).unwrap_or(true) {
        r.enforce = false;
    }
    r.last = Some(now);
    r
}

/// 返回 true 表示本次调用把该 host 提升为 enforce（用于计数）。
fn clamp_risk(r: &mut Risk, now: Instant, auto: bool, threshold: i32) -> bool {
    if r.score < 0 {
        r.score = 0;
    }
    if r.score > 20 {
        r.score = 20;
    }
    if !auto || r.enforce {
        return false;
    }
    let total = r.anti + r.behavior + r.latent;
    if r.score < threshold || total < 3 || categories(r.anti, r.behavior, r.latent) < 2 {
        return false;
    }
    r.enforce = true;
    r.until = Some(now + Duration::from_secs(ENFORCE_SECS));
    true
}

fn clamp(v: i64, min: i64, max: i64) -> i64 {
    if v < min {
        min
    } else if v > max {
        max
    } else {
        v
    }
}

fn truncate(s: &str, n: usize) -> String {
    if s.len() <= n {
        return s.to_string();
    }
    let mut cut = n;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s[..cut].to_string()
}

pub fn normalize_host(host: &str) -> String {
    let mut h = host.trim().to_ascii_lowercase();
    if let Some(stripped) = h.strip_suffix('.') {
        h = stripped.to_string();
    }
    if let Some(stripped) = h.strip_prefix("www.") {
        h = stripped.to_string();
    }
    h
}

/// 识别已知动态反拦截 loader 的 URL；只认明确文件名/路径，避免把普通含 ad 的路径误伤。
pub fn surrogate_kind(raw_url: &str) -> &'static str {
    let u = raw_url.to_ascii_lowercase();
    if u.contains("aclib") {
        "aclib"
    } else if u.contains("ferocitycandour") {
        "ferocitycandour"
    } else if u.contains("blockadblock")
        || u.contains("adblock-detector")
        || u.contains("anti-adblock")
        || u.contains("aoaddetect")
        || u.contains("adblockdetect")
        || u.contains("adblock-detect")
    {
        "generic"
    } else {
        ""
    }
}

/// 惰性替代脚本：保留全局对象，让站点的 typeof/属性探测看到“库存在”，
/// 但检测函数一律返回未拦截。
pub fn surrogate(kind: &str) -> &'static str {
    match kind.to_ascii_lowercase().as_str() {
        "aclib" => {
            "(function(){var a=window.aclib=window.aclib||{};a.detect=function(){return false};\
             a.check=function(){return false};a.isAdBlocked=function(){return false};a.version=\"0.0-netsanitizer\";})();"
        }
        "ferocitycandour" => {
            "(function(){var f=window.ferocitycandour=window.ferocitycandour||{};\
             f.check=function(){return false};f.detected=function(){return false};\
             f.isBlocked=function(){return false};})();"
        }
        _ => {
            "(function(){window.adblockDetected=false;window.canRunAds=true;\
             window.adblockDetect=function(){return false};})();"
        }
    }
}

/// 页面加载器中已知反拦截库的路径特征，供 enforce 片段在页面侧剔除。
pub const LOADER_PATTERN: &str =
    "(aclib|ferocitycandour|blockadblock|adblock-detector|anti-adblock|aoaddetect|adblockdetect|adblock-detect)";

const PAGE_JS: &str = r#"(function(){
if(window.top!==window.self||window.__netsanitizerPage)return;window.__netsanitizerPage=1;
var API="/.well-known/netsanitizer-page/event",TOKEN="__TOKEN__",ANTI=__ANTI__,BEHAVIOR=__BEHAVIOR__,seen={};
function send(type,kind,detail,extra){
 try{var b={type:type,kind:kind,host:location.hostname.replace(/^www\./,""),detail:String(detail||"").slice(0,80),mode:"shadow"};
 if(extra)for(var k in extra)b[k]=extra[k];
 var s=JSON.stringify(b);if(navigator.sendBeacon){navigator.sendBeacon(API+"?token="+encodeURIComponent(TOKEN),new Blob([s],{type:"application/json"}));return}
 fetch(API+"?token="+encodeURIComponent(TOKEN),{method:"POST",headers:{"Content-Type":"application/json"},body:s,keepalive:true}).catch(function(){});
 }catch(e){}
}
function once(k,f){if(seen[k])return;seen[k]=1;f()}
function loader(u){u=String(u||"").toLowerCase();return /(aclib|ferocitycandour|blockadblock|adblock-detector|anti-adblock|aoaddetect|adblockdetect|adblock-detect)/.test(u)}
function scan(root){
 if(!ANTI||!root||!root.querySelectorAll)return;
 var scripts=root.querySelectorAll("script[src],iframe[src]");
 for(var i=0;i<scripts.length;i++){
  var u=scripts[i].getAttribute("src")||"";
  if(loader(u))once("l:"+u,function(){send("anti","loader","dynamic-loader",{url:u.slice(0,240)})});
  if(scripts[i].tagName==="IFRAME"&&u==="about:blank")once("b:"+(scripts[i].id||scripts[i].className||"blank"),function(){send("anti","blank","about-blank")});
 }
}
function globals(){
 if(!ANTI)return;
 ["aclib","ferocitycandour","AdblockDetector","adblockDetected","canRunAds","blockAdBlock","adblockDetect","FuckAdBlock","fuckAdBlock","BlockAdBlock"].forEach(function(n){
  try{if(n in window)once("g:"+n,function(){send("anti","global",n)})}catch(e){}
 });
}
function overlay(){
 if(!BEHAVIOR)return;
 try{
  var vw=window.innerWidth||document.documentElement.clientWidth||0;
  var vh=window.innerHeight||document.documentElement.clientHeight||0;
  if(!vw||!vh)return;
  var all=document.querySelectorAll("body *"),n=0,ad=0,best=0,bestZ=0,bestHidden=0,limit=Math.min(all.length,3000);
  for(var i=0;i<limit;i++){
   var el=all[i],cs=window.getComputedStyle?getComputedStyle(el):null;
   if(!cs||cs.display==="none"||cs.visibility==="hidden")continue;
   var op=parseFloat(cs.opacity||"1");
   var pos=cs.position;if(pos!=="fixed"&&pos!=="absolute")continue;
   var z=parseInt(cs.zIndex||"0",10)||0;
   var r=el.getBoundingClientRect(),area=Math.max(0,r.width)*Math.max(0,r.height);
   var mark=/(adblock|blockad|anti-ad|ad-cover|ad-overlay)/i.test((el.id||"")+" "+(el.className||""));
   var min=mark?0.15:0.45;
   if(area<vw*vh*min)continue;
   var hidden=op<0.05;
   if(hidden&&(cs.pointerEvents==="none"||area<vw*vh*0.8))continue;
   if(!mark&&z<1000)continue;
   n++;ad=ad||mark;if(area>best){best=area;bestZ=z;bestHidden=hidden?1:0}
  }
  if(n>0&&(ad||bestZ>=1000))send("behavior","occlusion",ad?"cover-adblock":(bestHidden?"cover-invisible":"cover-overlay"),{count:n,area_pct:Math.round(best/(vw*vh)*100),z:bestZ});
 }catch(e){}
}
if(ANTI){
 globals();scan(document);setTimeout(globals,1000);setTimeout(globals,4000);
 try{new MutationObserver(function(ms){for(var i=0;i<ms.length;i++){for(var j=0;j<ms[i].addedNodes.length;j++)scan(ms[i].addedNodes[j])}}).observe(document.documentElement||document,{childList:true,subtree:true})}catch(e){}
}
if(BEHAVIOR){
 var mutations=0,timer=0,clickAt=0;
 function adNodes(){var n=0;try{var all=document.querySelectorAll("[id*=ad],[class*=ad],[data-ad],[data-ad-slot]");for(var i=0;i<all.length;i++){var r=all[i].getBoundingClientRect();if(r.width>1&&r.height>1)n++}}catch(e){}return n}
 function check(kind,why){var n=adNodes();if(n>0){var e={count:n};if(kind==="click"||kind==="dwell")e.dwell_ms=Math.max(0,Date.now()-clickAt);send("behavior",kind,why,e)}}
 try{new MutationObserver(function(ms){
  mutations+=ms.length;
  if(!timer)timer=setTimeout(function(){timer=0;if(mutations>80){send("behavior","dom","mutation-burst",{count:mutations});check("dom","after-mutation");overlay()}mutations=0},1000);
 }).observe(document.documentElement||document,{childList:true,subtree:true})}catch(e){}
 document.addEventListener("click",function(){clickAt=Date.now();setTimeout(function(){check("click","after-click")},15000);setTimeout(function(){check("click","after-click-30s")},30000)},true);
 setTimeout(function(){clickAt=Date.now()-30000;check("dwell","after-dwell")},30000);
 setTimeout(overlay,1500);setTimeout(overlay,5000);setTimeout(overlay,12000);
 setTimeout(function(){try{var t=(document.body&&document.body.innerText||"").trim(),v=document.querySelectorAll("img,video,canvas,iframe").length;if(t.length<30&&v===0)send("break","empty","body-empty")}catch(e){}},8000);
}
})();"#;

const PAGE_ENFORCE_JS: &str = r#";(function(){if(__ENFORCE__!==1||window.top!==window.self)return;
try{document.querySelectorAll("script[src]").forEach(function(s){var u=(s.getAttribute("src")||"").toLowerCase();if(/(aclib|ferocitycandour|blockadblock|adblock-detector|anti-adblock|aoaddetect|adblockdetect|adblock-detect)/.test(u)){s.type="text/plain";s.removeAttribute("src")}})}catch(e){}
})();"#;

#[cfg(test)]
mod tests {
    use super::*;

    fn engine() -> Engine {
        Engine::new(Config {
            anti: true,
            behavior: true,
            anti_mode: "shadow".into(),
            behavior_mode: "shadow".into(),
            auto_enforce: true,
            enforce_score: 8,
            risk_window: Duration::from_secs(600),
        })
    }

    #[test]
    fn dedup_within_a_minute() {
        let e = engine();
        let ev = Event { typ: "anti".into(), kind: "loader".into(), host: "Example.COM".into(), detail: "dynamic-loader".into(), ..Default::default() };
        assert!(e.record(ev.clone()));
        assert!(!e.record(ev));
        let st = e.snapshot();
        assert_eq!(st.anti_loaders, 1);
        assert_eq!(st.events, 1);
    }

    #[test]
    fn invalid_event_rejected() {
        let e = engine();
        assert!(!e.record(Event { typ: "other".into(), kind: "loader".into(), host: "a.com".into(), ..Default::default() }));
        assert!(!e.record(Event { typ: "anti".into(), kind: "".into(), host: "a.com".into(), ..Default::default() }));
        assert!(!e.record(Event { typ: "anti".into(), kind: "loader".into(), host: "".into(), ..Default::default() }));
    }

    #[test]
    fn promotion_needs_two_categories() {
        let e = engine();
        let now = Instant::now();
        // 只靠 loader 连续累加：单一类别不允许自动转 enforce。
        for (i, detail) in ["a", "b", "c", "d", "e"].iter().enumerate() {
            let ev = Event { typ: "anti".into(), kind: "loader".into(), host: "x.com".into(), detail: detail.to_string(), ..Default::default() };
            assert!(e.record_at(ev, now + Duration::from_secs(70 * i as u64)));
        }
        assert!(!e.should_enforce_at("x.com", now + Duration::from_secs(400)));
        let ev = Event { typ: "behavior".into(), kind: "occlusion".into(), host: "x.com".into(), detail: "cover-adblock".into(), ..Default::default() };
        assert!(e.record_at(ev, now + Duration::from_secs(420)));
        assert!(e.should_enforce_at("x.com", now + Duration::from_secs(430)));
        assert!(e.snapshot().promotions >= 1);
    }

    #[test]
    fn enforce_expires() {
        let e = engine();
        let now = Instant::now();
        assert!(e.record_at(
            Event { typ: "anti".into(), kind: "loader".into(), host: "y.com".into(), detail: "d1".into(), ..Default::default() },
            now));
        assert!(e.record_at(
            Event { typ: "anti".into(), kind: "loader".into(), host: "y.com".into(), detail: "d2".into(), ..Default::default() },
            now + Duration::from_secs(65)));
        assert!(e.record_at(
            Event { typ: "behavior".into(), kind: "occlusion".into(), host: "y.com".into(), detail: "cover-adblock".into(), ..Default::default() },
            now + Duration::from_secs(130)));
        assert!(e.should_enforce_at("y.com", now + Duration::from_secs(140)));
        assert!(!e.should_enforce_at("y.com", now + Duration::from_secs(ENFORCE_SECS + 200)));
    }

    #[test]
    fn break_penalty_lowers_score() {
        let e = engine();
        let now = Instant::now();
        assert!(e.record_at(Event { typ: "anti".into(), kind: "loader".into(), host: "z.com".into(), detail: "l1".into(), ..Default::default() }, now));
        assert!(e.record_at(Event { typ: "break".into(), kind: "empty".into(), host: "z.com".into(), detail: "body-empty".into(), ..Default::default() }, now + Duration::from_secs(70)));
        let st = e.snapshot();
        assert_eq!(st.page_breaks, 1);
        assert!(st.risk.iter().all(|r| r.score <= 20));
    }

    #[test]
    fn script_reflects_mode() {
        let mut cfg = Config::default();
        cfg.anti_mode = "shadow".into();
        let e = Engine::new(cfg);
        let js = e.script("www.demo.com");
        assert!(js.contains(PAGE_TOKEN));
        assert!(js.contains(",ANTI=1,BEHAVIOR=1,"));
        assert!(js.contains("if(0!==1"));

        let mut cfg2 = Config::default();
        cfg2.anti_mode = "enforce".into();
        let e2 = Engine::new(cfg2);
        assert!(e2.script("demo.com").contains("if(1!==1"));

        let mut off = Config::default();
        off.anti = false;
        off.behavior = false;
        assert!(Engine::new(off).script("demo.com").is_empty());
    }

    #[test]
    fn surrogate_selection() {
        assert_eq!(surrogate_kind("https://cdn.example/aclib.js"), "aclib");
        assert_eq!(surrogate_kind("https://a.b/blockadblock-3.js"), "generic");
        assert_eq!(surrogate_kind("https://a.b/ads/banner.js"), "");
        assert!(surrogate("aclib").contains("window.aclib"));
    }

    #[test]
    fn latent_feeds_risk_and_crosses_two_categories() {
        let e = engine();
        let now = Instant::now();
        // 单靠 anti 一类连续累加不足以转 enforce
        for (i, detail) in ["a", "b", "c"].iter().enumerate() {
            let ev = Event { typ: "anti".into(), kind: "loader".into(), host: "latent.com".into(), detail: detail.to_string(), ..Default::default() };
            assert!(e.record_at(ev, now + Duration::from_secs(70 * i as u64)));
        }
        assert!(!e.should_enforce_at("latent.com", now + Duration::from_secs(230)));
        // latent 喂分后成为第二类证据
        e.note_latent_at("latent.com", 0.9, now + Duration::from_secs(240));
        assert!(e.should_enforce_at("latent.com", now + Duration::from_secs(250)));
        let st = e.snapshot();
        let r = st.risk.iter().find(|r| r.host == "latent.com").expect("risk host");
        assert!(r.latent > 0);
        // 空 host 不产生风险项
        let before = e.snapshot().risk_hosts;
        e.note_latent("", 0.9);
        assert_eq!(e.snapshot().risk_hosts, before);
    }

    #[test]
    fn host_normalization() {
        assert_eq!(normalize_host("  WWW.Example.COM. "), "example.com");
    }
}
