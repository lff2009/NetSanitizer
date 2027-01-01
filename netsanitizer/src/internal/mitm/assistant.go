package mitm

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/rulefile"
)

const assistantPath = "/.well-known/netsanitizer-assistant/rules"

// 助手保存的规则直接写进 LuCI「自定义规则」页对应的文件，用户不用再去别处找，
// 保存后立刻能在设置页看到并手工修改。旧版单独写的 99-assistant.txt 会被合并过来。
const (
	assistantCustomRules = "/etc/netsanitizer/rules.d/99-custom.txt"
	assistantLegacyRules = "/etc/netsanitizer/rules.d/99-assistant.txt"
	assistantLegacyStub  = "! 本文件的规则已合并到 99-custom.txt（设置页 → 自定义规则），可在这两处手工修改\n"
)

func assistantToken() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return ""
	}
	return hex.EncodeToString(b)
}

// sanitizeHotkey 收敛快捷键配置到安全字符集，避免注入脚本语法。
// 只接受「修饰键+主键」形式，例如 Alt+A、Ctrl+Shift+K、F8 这类组合需带修饰键。
func sanitizeHotkey(v string) string {
	v = strings.TrimSpace(v)
	out := make([]rune, 0, len(v))
	for _, r := range v {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '+':
			out = append(out, r)
		}
	}
	s := string(out)
	if s == "" || len(s) > 32 || !strings.Contains(s, "+") {
		return "Alt+A"
	}
	return s
}

func (s *Server) assistantScript() string {
	if s == nil || !s.cfg.Assistant || s.cfg.AssistantToken == "" {
		return ""
	}
	js := strings.ReplaceAll(assistantJS, "__NETSANITIZER_TOKEN__", s.cfg.AssistantToken)
	return strings.ReplaceAll(js, "__NETSANITIZER_HOTKEY__", sanitizeHotkey(s.cfg.AssistantHotkey))
}

// handleAssistant 拦截保留路径，避免请求落到上游站点。只接受同源 POST + token。
func (s *Server) handleAssistant(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != assistantPath {
		return false
	}
	if !s.cfg.Assistant {
		http.NotFound(w, r)
		return true
	}
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = io.WriteString(w, `{"ok":false,"error":"method"}`)
		return true
	}
	if s.cfg.AssistantToken == "" || r.Header.Get("X-NetSanitizer-Token") != s.cfg.AssistantToken {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"ok":false,"error":"token"}`)
		return true
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 8<<10))
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"ok":false,"error":"body"}`)
		return true
	}
	var req struct {
		Action string `json:"action"`
		Rule   string `json:"rule"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"ok":false,"error":"json"}`)
		return true
	}
	req.Rule = strings.TrimSpace(req.Rule)
	if !validAssistantRule(req.Rule) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"ok":false,"error":"rule"}`)
		return true
	}
	count, err := s.writeAssistantRule(req.Action, req.Rule)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
		return true
	}
	go s.reloadAssistantRules()
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "count": count})
	return true
}

func validAssistantRule(rule string) bool {
	if rule == "" || len(rule) > 1024 || strings.ContainsAny(rule, "\r\n") {
		return false
	}
	if strings.HasPrefix(rule, "||") || strings.HasPrefix(rule, "@@") {
		return true
	}
	// 元素隐藏：host##selector / host#@#selector / host#?#selector / host#$?#selector
	for _, sep := range []string{"##", "#@#", "#?#", "#$?#"} {
		if i := strings.Index(rule, sep); i > 0 && i+len(sep) < len(rule) {
			return true
		}
	}
	return false
}

// assistantRulesPath 决定规则落盘位置。uci 里若还是旧默认值（单独文件）或为空，
// 一律归一化到 LuCI「自定义规则」页的文件，避免助手规则藏在别的文件里看不到。
func (s *Server) assistantRulesPath() string {
	return rulefile.NormalizePath(s.cfg.AssistantRules, assistantLegacyRules, assistantCustomRules)
}

// countRuleLines 只数“会被当规则加载”的行，注释与空行不算。
func countRuleLines(lines []string) int { return rulefile.CountRules(lines) }

// writeAssistantRuleLocked 在已持有 assistantMu 的前提下增删一行规则。
// 目标文件是用户在 LuCI 里手工编辑的自定义规则文件，所以交给 rulefile 做最小改动：
// 命中就删、没命中就追加，其余行原样保留。
func (s *Server) writeAssistantRuleLocked(action, rule string) (int, error) {
	return rulefile.WriteRule(s.assistantRulesPath(), action, rule)
}

func (s *Server) writeAssistantRule(action, rule string) (int, error) {
	s.assistantMu.Lock()
	defer s.assistantMu.Unlock()
	return s.writeAssistantRuleLocked(action, rule)
}

// migrateLegacyAssistantRules 把旧版 99-assistant.txt 里的规则搬进自定义规则文件，
// 再把旧文件收成一行注释，避免同一规则被两个文件重复加载。幂等，重复执行不会重复写入。
func (s *Server) migrateLegacyAssistantRules() {
	raw, err := os.ReadFile(assistantLegacyRules)
	if err != nil {
		return
	}
	var legacy []string
	for _, ln := range strings.Split(string(raw), "\n") {
		t := strings.TrimSpace(ln)
		if t == "" || strings.HasPrefix(t, "!") || strings.HasPrefix(t, "#") {
			continue
		}
		legacy = append(legacy, t)
	}
	if len(legacy) == 0 {
		return
	}
	s.assistantMu.Lock()
	moved := 0
	for _, r := range legacy {
		if _, err := s.writeAssistantRuleLocked("add", r); err != nil {
			break
		}
		moved++
	}
	if moved == len(legacy) {
		if err := os.WriteFile(assistantLegacyRules, []byte(assistantLegacyStub), 0o644); err == nil {
			fmt.Fprintf(os.Stderr, "assistant: migrated %d legacy rules into %s\n", moved, assistantCustomRules)
		}
	}
	s.assistantMu.Unlock()
	if moved > 0 {
		go s.reloadAssistantRules()
	}
}

// watchLegacyAssistantRules 兜住“边缘进程还是旧版、只会写 99-assistant.txt”的情况：
// 每 3 秒看一眼旧文件，里面出现规则就搬进自定义规则文件、并把旧文件收成一行注释。
// 新版边缘直接写自定义规则文件，这里读不到内容自然不动作；两端同时升级也不会重复搬。
func (s *Server) watchLegacyAssistantRules() {
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	for range t.C {
		s.migrateLegacyAssistantRules()
	}
}

func (s *Server) reloadAssistantRules() {
	time.Sleep(150 * time.Millisecond)
	ubus := ""
	for _, p := range []string{"ubus", "/bin/ubus", "/sbin/ubus", "/usr/bin/ubus"} {
		if v, err := exec.LookPath(p); err == nil {
			ubus = v
			break
		}
	}
	var cmd *exec.Cmd
	if ubus != "" {
		cmd = exec.Command(ubus, "call", "netsanitizer", "reload")
	} else {
		cmd = exec.Command("/etc/init.d/netsanitizer", "reload")
	}
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	_ = cmd.Run()
}

const assistantJS = `(function(){
if(window.top!==window.self||window.__netsanitizerAssistant)return;window.__netsanitizerAssistant=1;
var API="` + assistantPath + `",TOKEN="__NETSANITIZER_TOKEN__",HOTKEY="__NETSANITIZER_HOTKEY__"||"Alt+A",host=location.hostname.replace(/^www\./,"");
var HK=(function(){var o={ctrl:false,alt:false,shift:false,meta:false,key:""},p=String(HOTKEY).split("+");
for(var i=0;i<p.length;i++){var t=p[i].trim();if(!t)continue;var l=t.toLowerCase();
if(l==="ctrl"||l==="control")o.ctrl=true;else if(l==="alt"||l==="option")o.alt=true;else if(l==="shift")o.shift=true;else if(l==="meta"||l==="cmd"||l==="win"||l==="super")o.meta=true;else o.key=l}
if(!o.key)o.key="a";return o})();
function hkLabel(){var p=[];if(HK.ctrl)p.push("Ctrl");if(HK.alt)p.push("Alt");if(HK.shift)p.push("Shift");if(HK.meta)p.push("Meta");p.push(HK.key.length===1?HK.key.toUpperCase():HK.key);return p.join("+")}
function hkMatch(e){
if(!!e.ctrlKey!==HK.ctrl||!!e.altKey!==HK.alt||!!e.shiftKey!==HK.shift||!!e.metaKey!==HK.meta)return false;
var k=String(e.key||"").toLowerCase();
if(k===HK.key)return true;
if(HK.key.length>1){var c=String(e.code||"").toLowerCase();return c===HK.key||c==="key"+HK.key}
return false}
var picking=false,target=null,picked=null,current=null,levels=[],level=0,prevOutline="",panel=null,rule="",frame=null,frameTimer=0,previewEl=null,previewValue="",previewPriority="";
function cssEsc(v){return window.CSS&&CSS.escape?CSS.escape(v):String(v).replace(/[^a-zA-Z0-9_-]/g,"\\$&")}
function isRoot(n){return n===document.body||n===document.documentElement}
function sel(el){
 var p=[];for(var n=el;n&&n.nodeType===1&&p.length<5;n=n.parentElement){
  if(isRoot(n))break;
  var tag=n.tagName.toLowerCase(),part=tag;
  if(n.id&&/^[A-Za-z][\w-]*$/.test(n.id)){p.unshift("#"+cssEsc(n.id));break}
  var cls=[];for(var i=0;i<n.classList.length&&cls.length<2;i++){var c=n.classList[i];if(/^[A-Za-z][\w-]*$/.test(c)&&!/^(active|hover|focus|selected|open|show|ng|css|jsx|sc|svelte)/i.test(c))cls.push(c)}
  if(cls.length)part+="."+cls.map(cssEsc).join(".");
  var pa=n.parentElement;
  if(pa&&pa!==document.documentElement){var same=[];for(var j=0;j<pa.children.length;j++)if(pa.children[j].tagName===n.tagName)same.push(pa.children[j]);if(same.length>1)part+=":nth-of-type("+(same.indexOf(n)+1)+")"}
  p.unshift(part);
 }
 return p.join(" > ")
}
function buildLevels(el){
 var out=[];for(var n=el;n&&n.nodeType===1&&!isRoot(n)&&out.length<6;n=n.parentElement)out.push(n);
 return out.length?out:[el]
}
function urlDomain(u){try{var x=new URL(u,location.href);return {host:x.hostname.replace(/^www\./,""),path:x.pathname}}catch(e){return null}}
function ruleFor(kind,el){
 if(kind==="hide")return el?host+"##"+sel(el):"";
 var raw=el?(el.getAttribute("src")||el.getAttribute("data-src")||el.getAttribute("href")||""):"";
 var u=urlDomain(raw);
 if(kind==="domain"&&u)return "||"+u.host+"^";
 if(kind==="url"&&u)return "||"+u.host+(u.path&&u.path!=="/"?u.path:"")+"^";
 return "";
}
function restore(){if(target){try{target.style.outline=prevOutline}catch(e){}target=null}prevOutline=""}
function stopPick(){picking=false;if(window.__adkFab)window.__adkFab.removeAttribute("data-state");restore();document.removeEventListener("mousemove",move,true);document.removeEventListener("click",click,true);document.removeEventListener("keydown",key,true)}
function ensureFrame(){
 if(frame)return;
 frame=document.createElement("div");
 frame.style.cssText="position:fixed;z-index:2147483646;pointer-events:none;display:none;border:2px solid #ff5a3d;background:rgba(255,90,61,.12);box-sizing:border-box";
 var lab=document.createElement("span");lab.setAttribute("data-flabel","");lab.style.cssText="position:absolute;left:-2px;top:-21px;background:#ff5a3d;color:#fff;font:600 11px/19px system-ui;padding:0 6px;border-radius:3px;white-space:nowrap";frame.appendChild(lab);
 document.body.appendChild(frame);
 addEventListener("scroll",drawFrame,true);addEventListener("resize",drawFrame,true);
 if(frameTimer)clearInterval(frameTimer);
 frameTimer=setInterval(drawFrame,250)
}
function stopFrame(){
 if(frameTimer){clearInterval(frameTimer);frameTimer=0}
 removeEventListener("scroll",drawFrame,true);removeEventListener("resize",drawFrame,true);
 if(frame&&frame.parentNode)frame.parentNode.removeChild(frame);frame=null;
}
function drawFrame(){
 if(!frame||!current)return;
 var r=current.getBoundingClientRect();
 if(!r.width||!r.height||r.bottom<0||r.top>innerHeight||r.right<0||r.left>innerWidth){frame.style.display="none";return}
 frame.style.display="block";frame.style.left=r.left+"px";frame.style.top=r.top+"px";frame.style.width=r.width+"px";frame.style.height=r.height+"px";
 var lab=frame.querySelector("[data-flabel]");if(lab)lab.textContent="范围 "+(level+1)+"/"+levels.length;
}
function stopPreview(){
 if(!previewEl)return;
 if(previewValue)previewEl.style.setProperty("display",previewValue,previewPriority);else previewEl.style.removeProperty("display");
 previewEl=null;previewValue="";previewPriority="";
 if(panel){var b=panel.querySelector("[data-act='preview']");if(b)b.textContent="预览"}
}
function togglePreview(){
 if(!current)return;
 if(previewEl){stopPreview();msg("已恢复显示");return}
 previewEl=current;previewValue=previewEl.style.getPropertyValue("display");previewPriority=previewEl.style.getPropertyPriority("display");
 previewEl.style.setProperty("display","none","important");
 if(panel){var b=panel.querySelector("[data-act='preview']");if(b)b.textContent="取消预览"}
 msg("预览：已临时隐藏选中区域")
}
function applyLevel(v){
 if(!levels.length)return;
 v=Math.max(0,Math.min(levels.length-1,parseInt(v,10)||0));
 stopPreview();
 level=v;current=levels[v];rule=host+"##"+sel(current);
 ensureFrame();drawFrame();
 if(!panel)return;
 var input=panel.querySelector("[data-rule]");if(input)input.value=rule;
 var slider=panel.querySelector("[data-depth]");if(slider&&slider.value!==String(v))slider.value=v;
 var st=panel.querySelector("[data-status]");if(st){var short=sel(current);if(short.length>40)short=short.slice(0,40)+"…";st.textContent="已选中：范围 "+(v+1)+"/"+levels.length+" · "+short}
}
function show(el){
 if(!el)return;
 picked=el;levels=buildLevels(el);level=0;current=levels[0];
 if(!panel)build();panel.style.display="block";msg("");
 var slider=panel.querySelector("[data-depth]");if(slider){slider.min="0";slider.max=String(levels.length-1);slider.value="0"}
 applyLevel(0);
}
function closeAll(){
 stopPick();stopPreview();stopFrame();current=null;picked=null;levels=[];rule="";
 if(panel)panel.style.display="none";
}
function move(e){if(!picking)return;var el=e.target;if(!el||el===target)return;restore();target=el;prevOutline=el.style.outline;el.style.outline="2px solid #ff3b30"}
function key(e){if(e.key!=="Escape")return;if(picking)stopPick();else closeAll()}
function click(e){if(!picking)return;e.preventDefault();e.stopPropagation();var el=e.target;stopPick();show(el)}
function build(){
 panel=document.createElement("div");panel.style.cssText="position:fixed;left:20px;bottom:70px;z-index:2147483647;width:320px;max-width:calc(100vw - 40px);max-height:calc(100vh - 90px);overflow:auto;background:#1f2329;color:#fff;border-radius:10px;box-shadow:0 8px 30px rgba(0,0,0,.35);font:13px/1.5 system-ui,-apple-system,sans-serif;padding:12px";
 panel.innerHTML='<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px"><b style="font-size:14px;letter-spacing:.2px">NetSanitizer 规则助手</b><span data-title-hk style="margin-left:8px;color:#8b96a5;font-size:11px;font-weight:500"></span><button data-close style="background:none;border:0;color:#aaa;font-size:18px;cursor:pointer">×</button></div><div data-status style="color:#9aa4b2;font-size:12px;margin-bottom:6px">先点“选择元素”，再点网页里的广告</div><div style="display:flex;align-items:center;gap:8px;margin:2px 0 2px"><span style="font-weight:600">Min</span><input data-depth type="range" min="0" max="0" value="0" style="flex:1;accent-color:#ff5a3d"><span style="font-weight:600">Max</span></div><div style="color:#9aa4b2;font-size:12px">移动滑块以调整框选大小</div><textarea data-rule readonly style="width:100%;height:54px;box-sizing:border-box;margin-top:8px;background:#11151a;color:#7ee787;border:1px solid #333a45;border-radius:6px;padding:6px;font:12px/1.4 ui-monospace,monospace;resize:none"></textarea><div style="display:flex;flex-wrap:wrap;gap:6px;margin-top:8px"><button data-act="hide">隐藏元素</button><button data-act="url">拦截网址</button><button data-act="domain">拦截域名</button><button data-act="preview">预览</button><button data-act="copy">复制</button><button data-act="save">保存</button></div><button data-act="pick" style="display:block;margin:9px auto 0;background:none;border:0;color:#7aa2ff;cursor:pointer;font:12px system-ui">选择其它元素</button><div data-msg style="color:#9aa4b2;font-size:12px;margin-top:6px;min-height:16px"></div>';
 panel.querySelectorAll("button").forEach(function(b){var a=b.dataset.act;if(a==="pick"||b.hasAttribute("data-close"))return;b.style.cssText="background:#2b313b;color:#fff;border:1px solid #3a4250;border-radius:6px;padding:5px 8px;cursor:pointer;font-size:12px";if(a==="save"){b.style.background="#2f6fed";b.style.borderColor="#2f6fed";b.style.fontWeight="600"}b.onclick=function(){if(a==="close"){closeAll();return}if(a==="save"){save();return}if(a==="copy"){copy(rule);return}if(a==="preview"){togglePreview();return}if(a==="pick"){start();return}if(!current)return;var el=a==="hide"?current:(picked||current);rule=ruleFor(a,el);if(!rule){msg("这个元素没有可拦截的网址");return}panel.querySelector("[data-rule]").value=rule;msg("已生成规则，可拖动滑块调整范围")}});
 var close=panel.querySelector("[data-close]");if(close)close.onclick=closeAll;
 var pk=panel.querySelector("[data-act='pick']");if(pk)pk.onclick=start;
 var sl=panel.querySelector("[data-depth]");if(sl)sl.oninput=function(){applyLevel(this.value)};
 var thk=panel.querySelector("[data-title-hk]");if(thk)thk.textContent=hkLabel();
 document.body.appendChild(panel)
}
function msg(t){if(!panel)return;var m=panel.querySelector("[data-msg]");if(m)m.textContent=t}
function copy(t){try{navigator.clipboard.writeText(t);msg("已复制")}catch(e){var x=panel.querySelector("[data-rule]");x.select();document.execCommand("copy");msg("已复制")}}
function save(){if(!rule){msg("先生成规则");return}msg("保存中…");fetch(API,{method:"POST",headers:{"Content-Type":"application/json","X-NetSanitizer-Token":TOKEN},body:JSON.stringify({action:"add",rule:rule})}).then(function(r){return r.json()}).then(function(j){if(j.ok){msg("已保存，重载中（约 1-2 秒）")}else msg("保存失败："+(j.error||"unknown"))}).catch(function(){msg("保存失败，请确认已登录路由器网络")})}
function start(){stopPick();stopPreview();stopFrame();current=null;picked=null;levels=[];rule="";picking=true;if(window.__adkFab)window.__adkFab.setAttribute("data-state","picking");if(panel)panel.style.display="none";document.addEventListener("mousemove",move,true);document.addEventListener("click",click,true);document.addEventListener("keydown",key,true)}
var STYLE_ID="__nsz_assistant_style";
function injectStyle(){
if(document.getElementById(STYLE_ID))return;
var st=document.createElement("style");st.id=STYLE_ID;
st.textContent=".nsz-fab{position:fixed;left:20px;bottom:20px;z-index:2147483647;width:46px;height:46px;padding:0;margin:0;border-radius:14px;border:1px solid rgba(255,255,255,.3);background:linear-gradient(135deg,#22d3ee 0%,#3b82f6 52%,#6366f1 100%);box-shadow:0 8px 22px rgba(37,99,235,.42),inset 0 1px 0 rgba(255,255,255,.35);cursor:pointer;display:flex;align-items:center;justify-content:center;opacity:.94;transition:transform .18s ease,box-shadow .18s ease,opacity .18s ease}"+
".nsz-fab:hover{transform:translateY(-2px) scale(1.04);opacity:1;box-shadow:0 12px 26px rgba(37,99,235,.5)}"+
".nsz-fab:active{transform:scale(.95)}"+
".nsz-fab>svg{width:25px;height:25px;display:block;filter:drop-shadow(0 1px 1px rgba(15,23,42,.28))}"+
".nsz-fab::after{content:'';position:absolute;left:0;top:0;right:0;bottom:0;border-radius:inherit;animation:adkPulse 2.8s ease-out 1.4s infinite}"+
"@keyframes adkPulse{0%{box-shadow:0 0 0 0 rgba(34,211,238,.5)}70%{box-shadow:0 0 0 13px rgba(34,211,238,0)}100%{box-shadow:0 0 0 0 rgba(34,211,238,0)}}"+
".nsz-fab[data-state=picking]{background:linear-gradient(135deg,#fb923c,#ff5a3d);box-shadow:0 10px 26px rgba(255,90,61,.45)}"+
".nsz-fab[data-state=picking]::after{animation:adkBreathe 1.1s ease-in-out infinite}"+
"@keyframes adkBreathe{0%,100%{box-shadow:0 0 0 0 rgba(255,90,61,.55)}60%{box-shadow:0 0 0 14px rgba(255,90,61,0)}}"+
"@media (prefers-reduced-motion:reduce){.nsz-fab::after{animation:none}.nsz-fab[data-state=picking]::after{animation:none}}";
(document.head||document.documentElement).appendChild(st)
}
function fabIcon(){
return '<svg viewBox="0 0 48 48" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">'+
'<path d="M24 6.2 36.4 10.6V21.8C36.4 30.1 31.1 36.7 24 39.8 16.9 36.7 11.6 30.1 11.6 21.8V10.6Z" fill="rgba(255,255,255,.16)" stroke="#fff" stroke-width="3.2" stroke-linejoin="round"/>'+
'<path d="M29.4 19.2C28 17.8 26.4 17.1 24.4 17.3 21.9 17.6 20.4 19 20.6 20.8 20.8 22.3 22.1 23 24.3 23.4 27.4 24 29 25 29.2 26.9 29.4 29.1 27.4 30.6 24.5 30.7 22.4 30.7 20.7 30.1 19.2 28.8" fill="none" stroke="#fff" stroke-width="3.2" stroke-linecap="round" stroke-linejoin="round"/></svg>'
}
function mountRoot(){return document.documentElement||document.body}
function fitFixed(el,left,bottomOffset){
try{
var r=el.getBoundingClientRect();
var vis=r.width>8&&r.height>8&&r.right>0&&r.bottom>0&&r.left<window.innerWidth&&r.top<window.innerHeight;
if(vis){
if(el.getAttribute("data-nszabs")==="1"){el.removeAttribute("data-nszabs");el.style.position="fixed";el.style.left=left+"px";el.style.bottom=bottomOffset+"px";el.style.top="auto"}
return
}
el.setAttribute("data-nszabs","1");el.style.position="absolute";
el.style.left=(window.pageXOffset+left)+"px";
el.style.bottom="auto";
el.style.top=(window.pageYOffset+window.innerHeight-bottomOffset-(el.offsetHeight||46))+"px"
}catch(e){}
}
function ensureMounted(){
try{
var root=mountRoot();if(!root)return;
if(!document.getElementById(STYLE_ID))injectStyle();
var btn=window.__adkFab;
if(btn){if(!root.contains(btn))root.appendChild(btn);fitFixed(btn,20,20)}
if(frame&&!document.contains(frame)){frame=null;if(picking){ensureFrame();drawFrame()}}
if(panel){if(!document.contains(panel)){panel=null;picking=false}else fitFixed(panel,20,70)}
}catch(e){}
}
function watch(){
ensureMounted();
setInterval(ensureMounted,1000);
window.addEventListener("scroll",ensureMounted,{passive:true});
window.addEventListener("resize",ensureMounted);
document.addEventListener("visibilitychange",function(){if(!document.hidden)ensureMounted()});
try{var mo=new MutationObserver(ensureMounted);mo.observe(mountRoot(),{childList:true})}catch(e){}
}
function ready(){
injectStyle();
var btn=document.createElement("button");
btn.type="button";btn.className="nsz-fab";
btn.title="NetSanitizer 规则助手（"+hkLabel()+"）";
btn.setAttribute("aria-label","NetSanitizer 规则助手");
btn.innerHTML=fabIcon();
btn.onclick=start;
document.body.appendChild(btn);
window.__adkFab=btn;
document.addEventListener("keydown",function(e){if(hkMatch(e)){if(e.repeat)return;e.preventDefault();start()}})
watch()
}
if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",ready);else ready();
})();`
