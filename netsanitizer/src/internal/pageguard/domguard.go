package pageguard

import (
	"os"
	"strings"
	"sync"
)

// 主动 DOM 防护（自动删除/隐藏页内广告位）的 Go 侧实现。
//
// 线上流量有三条解密路径：Rust 边缘自己解、Rust 把连接交给 Go 解、H3 由 Rust 解。
// 只在 Rust 侧注入会出现「同一个站，有时有效果有时没有」——所以 Go 侧也要注入，
// 且两份脚本必须保持字节级同一逻辑（Rust 侧见 rust/src/domguard.rs）。
// 判据只依赖结构与样式，不含任何域名名单。

// DomGuard 运行模式。
const (
	DomModeOff     = 0
	DomModeShadow  = 1
	DomModeEnforce = 2
)

var (
	domOnce sync.Once
	domMode = DomModeShadow
)

// DomGuardMode 读 /etc/netsanitizer/domguard.conf 的 mode=（进程内只读一次，
// 改完必须重启 Go 进程；Rust 侧 reload_edge 同理）。
func DomGuardMode() int {
	domOnce.Do(func() {
		b, err := os.ReadFile("/etc/netsanitizer/domguard.conf")
		if err != nil {
			return
		}
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, "mode=") {
				continue
			}
			switch strings.TrimSpace(strings.TrimPrefix(line, "mode=")) {
			case "off", "0", "false":
				domMode = DomModeOff
			case "enforce", "1", "true":
				domMode = DomModeEnforce
			default:
				domMode = DomModeShadow
			}
		}
	})
	return domMode
}

func domModeName(m int) string {
	if m == DomModeEnforce {
		return "enforce"
	}
	return "shadow"
}

// DomGuardJS 生成注入脚本；off 模式返回空串（不注入任何东西）。
func DomGuardJS(token string) string {
	m := DomGuardMode()
	if m == DomModeOff {
		return ""
	}
	js := strings.ReplaceAll(domJS, "__TOKEN__", token)
	return strings.ReplaceAll(js, "__MODE__", domModeName(m))
}

const domJS = `;(function(){
if(window.top!==window.self)return;
if(window.__adkDom)return;window.__adkDom=1;
var API="/.well-known/netsanitizer-page/event",TOK="__TOKEN__",MODE="__MODE__";
var ACTS=0,SEEN={};
function post(detail,extra){
 try{
  var b={type:"behavior",kind:"domguard",detail:detail,host:location.hostname,url:location.href.slice(0,240),count:1};
  if(extra){if(extra.area)b.area_pct=Math.round(extra.area);if(extra.z)b.z=extra.z;}
  var s=JSON.stringify(b);
  if(navigator.sendBeacon){navigator.sendBeacon(API+"?token="+encodeURIComponent(TOK),s);return;}
  fetch(API+"?token="+encodeURIComponent(TOK),{method:"POST",body:s,keepalive:true,headers:{"Content-Type":"application/json"}});
 }catch(e){}
}
function vw(){return window.innerWidth||document.documentElement.clientWidth||0}
function vh(){return window.innerHeight||document.documentElement.clientHeight||0}
function cs(el){return window.getComputedStyle?window.getComputedStyle(el):null}
function box(el){try{return el.getBoundingClientRect()}catch(e){return null}}
function cls(el){try{var c=el.className;if(c&&typeof c==="object"&&c.baseVal!==undefined)c=c.baseVal;return (el.id||"")+" "+(c||"")}catch(e){return ""}}
function adMark(el){try{var s=cls(el);return /(^|[-_ ])(ad|ads|advert|advertise|sponsor|promo|gg|tuiguang)([-_ ]|$)/i.test(s)||el.hasAttribute("data-ad")||el.hasAttribute("data-ad-slot")||el.hasAttribute("data-ad-client")}catch(e){return false}}
function hasContent(el){
 try{
  if(el.querySelector&&el.querySelector("video,article,main,form,input,textarea,select"))return true;
  var t=el.innerText||"";if(t.length>0&&t.trim().length>120)return true;
 }catch(e){}
 return false;
}
// mediaCtx：自身或近亲是播放器/媒体容器。播放器的透明交互层、封面层、结束层都长这样，
// 结构上无法和广告遮罩区分，一律不碰（宁可漏，不误伤播放与选集）。
function mediaCtx(el){
 try{
  var p=el,d=0;
  while(p&&p.nodeType===1&&d<6){
   var n=((p.id||"")+" "+(typeof p.className==="string"?p.className:"")).toLowerCase();
   if(/(player|bpx|video-|video_|media|danmaku|dm-wrap|artplayer|dplayer|jwplayer|shaka|hls|playlist|episode)/.test(n))return true;
   p=p.parentNode;d++;
  }
 }catch(e){}
 return false;
}
// hasInteractive：块里有媒体、表单控件，或 3 个以上可点链接（选集/列表/播放列表），
// 说明是交互主体而不是空壳广告层。
function hasInteractive(el){
 try{
  if(!el.querySelector)return false;
  if(el.querySelector("video,canvas,audio,input,select,textarea,[contenteditable=true]"))return true;
  var n=el.querySelectorAll("button,[role=button],a[href],[tabindex],a").length;
  if(n>=3)return true;
 }catch(e){}
 return false;
}
function judge(el){
 try{
  if(!el||el.nodeType!==1)return "";
  var tag=(el.tagName||"").toLowerCase();
  if(tag==="html"||tag==="body"||tag==="head"||tag==="script"||tag==="style")return "";
  var W=vw(),H=vh();if(!W||!H)return "";
  var r=box(el);if(!r)return "";
  var a=Math.max(0,r.width)*Math.max(0,r.height),pct=a/(W*H)*100;
  var s=cs(el);if(!s)return "";
  var z=parseInt(s.zIndex||"0",10)||0;
  if(tag==="iframe"){
   var pn=el.parentNode?el.parentNode.tagName.toLowerCase():"";
   if(r.width>=W*0.9&&r.height>=H*0.9&&(pn==="body"||pn==="html"))return "iframe-full";
   return "";
  }
  var op=parseFloat(s.opacity||"1");
  if(op<0.05&&s.pointerEvents!=="none"&&pct>=30&&z>=0&&!mediaCtx(el)&&!hasInteractive(el))return "invisible-shield";
  var pos=s.position;
  if(tag==="svg"&&pct>=60&&z>=1000&&!hasContent(el)&&!mediaCtx(el)&&!hasInteractive(el))return "svg-overlay";
  if(pos!=="fixed"&&pos!=="absolute")return "";
  if(pct>=45&&z>=1000&&!hasContent(el)&&!mediaCtx(el)&&!hasInteractive(el))return "overlay-full";
  if(pct>=5&&pct<=45&&z>=1000&&adMark(el)&&!hasContent(el)&&!mediaCtx(el))return "float-ad";
 }catch(e){}
 return "";
}
function act(el,why,area,z){
 var key=el.__adkKey||(el.__adkKey=why+"|"+(el.id||"")+"|"+(el.className&&el.className.baseVal!==undefined?el.className.baseVal:el.className||""));
 if(SEEN[key])return;SEEN[key]=1;
 var hold=hasContent(el);
 if(MODE!=="enforce"){post("would-"+why,{area:area,z:z});return;}
 if(ACTS>=200)return;ACTS++;
 if(hold){try{el.style.setProperty("display","none","important")}catch(e){}post("hide:"+why,{area:area,z:z});return;}
 try{if(el.parentNode)el.parentNode.removeChild(el);else el.style.setProperty("display","none","important")}catch(e){try{el.style.setProperty("display","none","important")}catch(e2){}}
 post("remove:"+why,{area:area,z:z});
}
function scan(root){
 try{
  if(!root||(root.nodeType!==1&&root.nodeType!==9))return;
  var list=[],W=vw(),H=vh();if(!W||!H)return;
  if(root.nodeType===1)list.push(root);
  var els=root.querySelectorAll?root.querySelectorAll("div,iframe,ins,section,aside,svg"):[];
  for(var i=0;i<els.length&&list.length<3000;i++)list.push(els[i]);
  for(var j=0;j<list.length;j++){
   var el=list[j],why=judge(el);if(!why)continue;
   var r=box(el),a=r?Math.max(0,r.width)*Math.max(0,r.height)/(W*H)*100:0;
   var s=cs(el),z=s?(parseInt(s.zIndex||"0",10)||0):0;
   act(el,why,a,z);
  }
 }catch(e){}
}
function boot(){
 scan(document);
 setTimeout(function(){scan(document)},1500);
 setTimeout(function(){scan(document)},5000);
 try{
  var t=0;
  new MutationObserver(function(ms){
   if(t)return;
   t=setTimeout(function(){t=0;for(var i=0;i<ms.length;i++){for(var j=0;j<ms[i].addedNodes.length;j++)scan(ms[i].addedNodes[j])}scan(document)},200);
  }).observe(document.documentElement||document,{childList:true,subtree:true,attributes:true,attributeFilter:["style","class"]});
 }catch(e){}
}
if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",boot);else boot();
})();`
