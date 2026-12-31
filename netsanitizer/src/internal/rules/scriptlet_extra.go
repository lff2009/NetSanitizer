package rules

import (
	"strconv"
	"strings"
)

// scriptletExtra 实现 uBO/AdGuard 中能在路由器注入端安全落地的其余 scriptlet。
// 复杂到无法在无浏览器上下文里等价实现的（如 evaldata-prune、google-ima 的完整
// SDK 行为）仍不在这里假装支持；这里只做有明确 DOM/JSON/网络语义的子集。
func scriptletExtra(name string, args []string) (string, bool) {
	switch name {
	case "json-prune":
		return jsonPruneScript(args), true
	case "json-prune-fetch-response":
		return jsonPruneFetchScript(args), true
	case "json-prune-xhr-response":
		return jsonPruneXHRScript(args), true
	case "abort-on-stack-trace":
		return abortOnStackScript(args), true
	case "google-ima":
		return googleIMAScript, true
	case "m3u-prune":
		return m3uPruneScript(args), true
	case "xml-prune":
		return xmlPruneScript(args), true
	case "set":
		return setScript(args), true
	case "spoof-css":
		return spoofCSSScript(args), true
	case "href-sanitizer":
		return hrefSanitizerScript(args), true
	case "prevent-innerhtml":
		return preventInnerHTMLScript(args), true
	case "nobab":
		return noAdBlockDetectorScript("bab"), true
	case "nofab":
		return noAdBlockDetectorScript("fab"), true
	case "prevent-refresh":
		return preventRefreshScript, true
	case "close-window":
		return closeWindowScript(args), true
	case "trusted-click-element":
		return trustedClickScript(args), true
	case "prevent-canvas":
		return preventCanvasScript(args), true
	case "disable-newtab-links":
		// uBO 别名：禁掉 target=_blank 的新标签跳转与 window.open。
		return disableNewTabLinksScript, true
	}
	return "", false
}

func jsQuote(s string) string { return strconv.Quote(s) }

// disableNewTabLinksScript 对应 uBO 的 disable-newtab-links：把 target=_blank
// 的链接改回当前标签页打开，并压掉 window.open 弹窗。
const disableNewTabLinksScript = "(function(){if(window.__adkDNTL)return;window.__adkDNTL=1;" +
	"try{window.open=function(){return null}}catch(e){}" +
	"document.addEventListener('click',function(e){try{var a=e.target;" +
	"while(a&&a.tagName!=='A'){a=a.parentNode}" +
	"if(a&&a.target&&a.target!=='_self'){a.target='_self'}}catch(x){}},true);})();"

func jsArray(items []string) string {
	q := make([]string, 0, len(items))
	for _, it := range items {
		q = append(q, jsQuote(it))
	}
	return "[" + strings.Join(q, ",") + "]"
}

// jsRegexExpr 把 /re/flags 转成 new RegExp("re","flags")。去掉 g，避免
// 后续多次 test 时 lastIndex 污染。
func jsRegexExpr(arg string) string {
	arg = strings.TrimSpace(arg)
	if len(arg) >= 2 && arg[0] == '/' {
		end := -1
		for i := len(arg) - 1; i > 0; i-- {
			if arg[i] == '/' && arg[i-1] != '\\' {
				end = i
				break
			}
		}
		if end > 0 {
			pat := arg[1:end]
			flags := strings.ReplaceAll(arg[end+1:], "g", "")
			return "new RegExp(" + jsQuote(pat) + "," + jsQuote(flags) + ")"
		}
	}
	return "new RegExp(" + jsQuote(arg) + ")"
}

// jsonPruneArgs 解析 uBO 的 path 列表；path 可以是一条参数里的空格分隔列表，
// 也可以是多个逗号参数。`propsToMatch` 后面的值视为 URL 过滤串。
func jsonPruneArgs(args []string) (paths []string, needle, urlFilter string) {
	rest := append([]string(nil), args[1:]...)
	for i := 0; i < len(rest); i++ {
		if strings.EqualFold(strings.TrimSpace(rest[i]), "propsToMatch") {
			if i+1 < len(rest) {
				urlFilter = strings.TrimSpace(rest[i+1])
			}
			rest = rest[:i]
			break
		}
	}
	if len(rest) == 0 || strings.TrimSpace(rest[0]) == "" {
		return nil, "", urlFilter
	}
	toks := strings.Fields(rest[0])
	if len(toks) == 0 {
		return nil, "", urlFilter
	}
	if len(toks) == 1 && toks[0] == "*" && len(rest) >= 2 {
		// `*, foo` 里的 foo 是 needle；`*, a.b` 这类是路径，不是 needle。
		if !strings.ContainsAny(rest[1], ".[") {
			return []string{"*"}, rest[1], urlFilter
		}
	}
	if len(toks) == 1 {
		for _, r := range rest[1:] {
			if strings.TrimSpace(r) != "" {
				toks = append(toks, strings.Fields(r)...)
			}
		}
	}
	if toks[0] == "*" && len(toks) >= 2 {
		if !strings.ContainsAny(toks[1], ".[") {
			return []string{"*"}, toks[1], urlFilter
		}
	}
	return toks, "", urlFilter
}

// jsonPruneBody 返回可复用的 JS 局部变量与 prune() 函数，不创建全局名字。
func jsonPruneBody(paths []string, needle string) string {
	star := "false"
	if len(paths) == 1 && paths[0] == "*" && needle != "" {
		star = "true"
	}
	return "var PATS=" + jsArray(paths) + ",NEEDLE=" + jsQuote(needle) + ",STAR=" + star + ";" +
		"var safe=function(x){try{return typeof x==='string'?x:JSON.stringify(x)}catch(e){return ''}};" +
		"var glob=function(p,k){if(p===k)return true;if(p.indexOf('*')<0)return false;" +
		"var q=p.replace(/[.+?^${}()|[\\]\\\\]/g,'\\\\$&').replace(/\\\\*/g,'.*');" +
		"try{return new RegExp('^'+q+'$').test(k)}catch(e){return false}};" +
		"var keyMatch=function(k){for(var i=0;i<PATS.length;i++){var p=PATS[i];if(p==='*')continue;if(glob(p,k))return true}return false};" +
		"var prune=function(v,d){if(!v||typeof v!=='object'||d>10)return;" +
		"if(Array.isArray(v)){for(var i=v.length-1;i>=0;i--){var e=v[i];" +
		"if(NEEDLE&&safe(e).indexOf(NEEDLE)>=0){try{v.splice(i,1)}catch(x){};continue}prune(e,d+1)}return}" +
		"for(var k in v){if(!Object.prototype.hasOwnProperty.call(v,k))continue;var val=v[k];" +
		"if(STAR){if(NEEDLE&&k.indexOf(NEEDLE)>=0){try{delete v[k]}catch(e){}}else if(val&&typeof val==='object'){prune(val,d+1)}else if(NEEDLE&&safe(val).indexOf(NEEDLE)>=0){try{delete v[k]}catch(e){}};continue}" +
		"var m=keyMatch(k);" +
		"if((m&&(!NEEDLE||safe(val).indexOf(NEEDLE)>=0))||(NEEDLE&&safe(val).indexOf(NEEDLE)>=0)){" +
		"try{delete v[k]}catch(e){}}else{prune(val,d+1)}}};"
}

func jsonPruneScript(args []string) string {
	paths, needle, _ := jsonPruneArgs(args)
	if len(paths) == 0 {
		return ""
	}
	return "(function(){var P=JSON.parse;if(!P)return;" + jsonPruneBody(paths, needle) +
		"var np=function(){var v=P.apply(JSON,arguments);try{prune(v,0)}catch(e){}return v};" +
		"try{Object.defineProperty(JSON,'parse',{value:np,writable:true,configurable:true})}catch(e){JSON.parse=np}})();"
}

func jsonPruneFetchScript(args []string) string {
	paths, needle, uf := jsonPruneArgs(args)
	if len(paths) == 0 {
		return ""
	}
	return "(function(){var f=window.fetch;if(!f)return;" + jsonPruneBody(paths, needle) +
		"var UF=" + jsQuote(uf) + ";" +
		"window.fetch=function(input,init){var u=String((input&&input.url)||input||'');" +
		"var p=f.apply(this,arguments);if(!p||!p.then||(UF&&u.indexOf(UF)<0))return p;" +
		"return p.then(function(r){if(!r||!r.clone)return r;var c=r.clone();" +
		"return c.text().then(function(t){try{var j=JSON.parse(t);prune(j,0);" +
		"return new Response(JSON.stringify(j),{status:r.status,statusText:r.statusText,headers:r.headers})" +
		"}catch(e){return r}},function(){return r})},function(e){throw e})}})();"
}

func jsonPruneXHRScript(args []string) string {
	paths, needle, uf := jsonPruneArgs(args)
	if len(paths) == 0 {
		return ""
	}
	return "(function(){var o=XMLHttpRequest.prototype.open,s=XMLHttpRequest.prototype.send;if(!o||!s)return;" +
		jsonPruneBody(paths, needle) + "var UF=" + jsQuote(uf) + ";" +
		"XMLHttpRequest.prototype.open=function(m,u){try{this.__adkU=String(u||'')}catch(e){}return o.apply(this,arguments)};" +
		"XMLHttpRequest.prototype.send=function(){var x=this;try{if(!UF||(x.__adkU||'').indexOf(UF)>=0){" +
		"x.addEventListener('readystatechange',function(){if(x.readyState!==4)return;try{" +
		"var j;if(x.responseType==='json'){j=x.response}else{j=JSON.parse(x.responseText)}prune(j,0);" +
		"if(x.responseType==='json'){x.response=j}else{try{Object.defineProperty(x,'responseText',{value:JSON.stringify(j),configurable:true})}catch(e){}}" +
		"}catch(e){}})}}catch(e){}return s.apply(this,arguments)};})();"
}

func abortOnStackScript(args []string) string {
	if len(args) < 3 || args[1] == "" || args[2] == "" {
		return ""
	}
	obj, key := jsPath(args[1])
	if key == "" {
		return ""
	}
	return "(function(){var o=" + obj + ",k=" + key + ",f=o[k];if(typeof f!=='function')return;" +
		"var w=function(){var s='';try{s=new Error().stack||''}catch(e){};" +
		"if(s.indexOf(" + jsQuote(args[2]) + ")>=0)throw new ReferenceError('netsanitizer');return f.apply(this,arguments)};" +
		"try{Object.defineProperty(o,k,{value:w,writable:true,configurable:true})}catch(e){try{o[k]=w}catch(e2){}}})();"
}

// googleIMAScript 是 IMA3 SDK 的轻量 shim：不请求广告，但保留视频播放器
// 依赖的 AdsLoader/AdsManager/事件序列，避免关闭 IMA 后页面黑屏或卡住。
const googleIMAScript = `(function(){if(window.google&&window.google.ima&&window.google.ima.VERSION)return;
var ima={VERSION:'3.764.0'};
function EH(){this.l={}}EH.prototype.addEventListener=function(t,c,o,x){var a=this.l;if(!Array.isArray(t))t=[t];for(var i=0;i<t.length;i++){var k=t[i];(a[k]||(a[k]=[])).push(c.bind(x||this))}};
EH.prototype.removeEventListener=function(t,c){var a=this.l;if(!Array.isArray(t))t=[t];for(var i=0;i<t.length;i++){var q=a[t[i]];if(q)for(var j=q.length-1;j>=0;j--)if(q[j]===c)q.splice(j,1)}};
function fire(o,t,e){var q=o.l&&o.l[t];if(!q)return;for(var i=0;i<q.length;i++){try{q[i](e)}catch(x){}}}
var ad={getAdId:function(){return ''},getAdPodInfo:function(){return {getAdPosition:function(){return 1},getTotalAds:function(){return 1},getPodIndex:function(){return 1},getTimeOffset:function(){return 0},getMaxDuration:function(){return -1},getIsBumper:function(){return false}}},getAdSystem:function(){return ''},getAdvertiserName:function(){return ''},getApiFramework:function(){return null},getCompanionAds:function(){return []},getContentType:function(){return ''},getCreativeAdId:function(){return ''},getCreativeId:function(){return ''},getDealId:function(){return ''},getDescription:function(){return ''},getDuration:function(){return 8.5},getHeight:function(){return 0},getMediaUrl:function(){return null},getMinSuggestedDuration:function(){return -2},getSkipTimeOffset:function(){return -1},getSurveyUrl:function(){return null},getTitle:function(){return ''},getTraffickingParameters:function(){return {}},getTraffickingParametersString:function(){return ''},getUiElements:function(){return ['']},getUniversalAdIdRegistry:function(){return 'unknown'},getUniversalAdIdValue:function(){return 'unknown'},getUniversalAdIds:function(){return []},getVastMediaBitrate:function(){return 0},getVastMediaHeight:function(){return 0},getVastMediaWidth:function(){return 0},getWidth:function(){return 0},getWrapperAdIds:function(){return ['']},getWrapperAdSystems:function(){return ['']},getWrapperCreativeIds:function(){return ['']},isLinear:function(){return true},isSkippable:function(){return true}};
function AE(type,code,vast,msg,req,ctx){this.type=type;this.errorCode=code;this.vastErrorCode=vast;this.message=msg;this.adsRequest=req;this.userRequestContext=ctx}
AE.prototype.getErrorCode=function(){return this.errorCode};AE.prototype.getInnerError=function(){return null};AE.prototype.getMessage=function(){return this.message};AE.prototype.getType=function(){return this.type};AE.prototype.getVastErrorCode=function(){return this.vastErrorCode};AE.prototype.toString=function(){return 'AdError '+this.errorCode+': '+this.message};
AE.ErrorCode={};AE.Type={};
function AEE(e){this.type='adError';this.error=e} AEE.prototype.getError=function(){return this.error};AEE.prototype.getUserRequestContext=function(){return (this.error&&this.error.userRequestContext)||{}};AEE.Type={AD_ERROR:'adError'};
function AME(type,req,ctx){this.type=type;this.adsRequest=req;this.userRequestContext=ctx}AME.prototype.getAdsManager=function(c,s){return manager};AME.prototype.getUserRequestContext=function(){return this.userRequestContext||{}};AME.Type={ADS_MANAGER_LOADED:'adsManagerLoaded'};
function AdsManager(){EH.call(this);this.volume=1} AdsManager.prototype=Object.create(EH.prototype);AdsManager.prototype.constructor=AdsManager;
AdsManager.prototype.collapse=function(){};AdsManager.prototype.configureAdsManager=function(){};AdsManager.prototype.destroy=function(){};AdsManager.prototype.discardAdBreak=function(){};AdsManager.prototype.expand=function(){};AdsManager.prototype.focus=function(){};
AdsManager.prototype.getAdSkippableState=function(){return false};AdsManager.prototype.getCuePoints=function(){return [0]};AdsManager.prototype.getCurrentAd=function(){return ad};AdsManager.prototype.getCurrentAdCuePoints=function(){return []};AdsManager.prototype.getRemainingTime=function(){return 0};AdsManager.prototype.getVolume=function(){return this.volume};
AdsManager.prototype.init=function(){};AdsManager.prototype.isCustomClickTrackingUsed=function(){return false};AdsManager.prototype.isCustomPlaybackUsed=function(){return false};AdsManager.prototype.pause=function(){};AdsManager.prototype.requestNextAdBreak=function(){};AdsManager.prototype.resize=function(){};AdsManager.prototype.resume=function(){};AdsManager.prototype.setVolume=function(v){this.volume=v};AdsManager.prototype.skip=function(){};AdsManager.prototype.stop=function(){};AdsManager.prototype.updateAdsRenderingSettings=function(){};AdsManager.prototype.start=function(){var self=this,seq=['loaded','start','contentPauseRequested','adBuffering','firstQuartile','midpoint','thirdQuartile','complete','allAdsCompleted','contentResumeRequested'];requestAnimationFrame(function(){for(var i=0;i<seq.length;i++)try{fire(self,seq[i],{type:seq[i],getAd:function(){return ad},getAdData:function(){return {}}})}catch(e){}})};
var manager=new AdsManager();
function Loader(){EH.call(this);this.settings=new Settings()}Loader.prototype=Object.create(EH.prototype);Loader.prototype.constructor=Loader;Loader.prototype.contentComplete=function(){};Loader.prototype.destroy=function(){};Loader.prototype.getSettings=function(){return this.settings};Loader.prototype.getVersion=function(){return ima.VERSION};
Loader.prototype.requestAds=function(req,ctx){var self=this;requestAnimationFrame(function(){try{fire(self,'adsManagerLoaded',new AME('adsManagerLoaded',req,ctx))}catch(e){}})};
function Settings(){this.f={};this.i=false;this.l='';this.p='';this.r=0;this.t='';this.v=''} Settings.prototype.getCompanionBackfill=function(){};Settings.prototype.getDisableCustomPlaybackForIOS10Plus=function(){return this.i};Settings.prototype.getFeatureFlags=function(){return this.f};Settings.prototype.getLocale=function(){return this.l};Settings.prototype.getNumRedirects=function(){return this.r};Settings.prototype.getPlayerType=function(){return this.t};Settings.prototype.getPlayerVersion=function(){return this.v};Settings.prototype.getPpid=function(){return this.p};Settings.prototype.isCookiesEnabled=function(){return true};Settings.prototype.setAutoPlayAdBreaks=function(){};Settings.prototype.setCompanionBackfill=function(){};Settings.prototype.setCookiesEnabled=function(){};Settings.prototype.setDisableCustomPlaybackForIOS10Plus=function(){};Settings.prototype.setFeatureFlags=function(){};Settings.prototype.setLocale=function(){};Settings.prototype.setNumRedirects=function(){};Settings.prototype.setPlayerType=function(){};Settings.prototype.setPlayerVersion=function(){};Settings.prototype.setPpid=function(){};Settings.prototype.setSessionId=function(){};Settings.prototype.setVpaidAllowed=function(){};Settings.prototype.setVpaidMode=function(){};Settings.prototype.getDisableFlashAds=function(){};Settings.prototype.setDisableFlashAds=function(){};
function ADC(c){try{var d=document.createElement('div');d.style.setProperty('display','none','important');d.style.setProperty('visibility','collapse','important');(c||document.body||document.documentElement).appendChild(d)}catch(e){}}ADC.prototype.destroy=function(){};ADC.prototype.initialize=function(){};
function AR(){}AR.prototype.setAdWillAutoPlay=function(){};AR.prototype.setAdWillPlayMuted=function(){};AR.prototype.setContinuousPlayback=function(){};
function AdEvent(t){this.type=t}AdEvent.prototype.getAd=function(){return ad};AdEvent.prototype.getAdData=function(){return {}};
AdEvent.Type={AD_BREAK_READY:'adBreakReady',AD_BUFFERING:'adBuffering',AD_CAN_PLAY:'adCanPlay',AD_METADATA:'adMetadata',AD_PROGRESS:'adProgress',ALL_ADS_COMPLETED:'allAdsCompleted',CLICK:'click',COMPLETE:'complete',CONTENT_PAUSE_REQUESTED:'contentPauseRequested',CONTENT_RESUME_REQUESTED:'contentResumeRequested',DURATION_CHANGE:'durationChange',EXPANDED_CHANGED:'expandedChanged',FIRST_QUARTILE:'firstQuartile',IMPRESSION:'impression',INTERACTION:'interaction',LINEAR_CHANGE:'linearChange',LINEAR_CHANGED:'linearChanged',LOADED:'loaded',LOG:'log',MIDPOINT:'midpoint',PAUSED:'pause',RESUMED:'resume',SKIPPABLE_STATE_CHANGED:'skippableStateChanged',SKIPPED:'skip',STARTED:'start',THIRD_QUARTILE:'thirdQuartile',USER_CLOSE:'userClose',VIDEO_CLICKED:'videoClicked',VIDEO_ICON_CLICKED:'videoIconClicked',VIEWABLE_IMPRESSION:'viewable_impression',VOLUME_CHANGED:'volumeChange',VOLUME_MUTED:'mute'};
function Pod(){}Pod.prototype.getAdPosition=function(){return 1};Pod.prototype.getIsBumper=function(){return false};Pod.prototype.getMaxDuration=function(){return -1};Pod.prototype.getPodIndex=function(){return 1};Pod.prototype.getTimeOffset=function(){return 0};Pod.prototype.getTotalAds=function(){return 1};
function CC(){}CC.prototype.getAdSlotId=function(){return ''};CC.prototype.getContent=function(){return ''};CC.prototype.getContentType=function(){return ''};CC.prototype.getHeight=function(){return 1};CC.prototype.getWidth=function(){return 1};
function UAI(){}UAI.prototype.getAdIdRegistry=function(){return ''};UAI.prototype.getAdIdValue=function(){return ''};
Object.assign(ima,{AdDisplayContainer:ADC,AdError:AE,AdErrorEvent:AEE,AdEvent:AdEvent,AdsLoader:Loader,AdsManager:manager,AdsManagerLoadedEvent:AME,AdsRequest:AR,CompanionAd:CC,AdPodInfo:Pod,UniversalAdIdInfo:UAI,settings:new Settings()});
ima.ImaSdkSettings=Settings;ima.AdsRenderingSettings={};ima.AdsManagerLoadedEvent=AME;ima.AdCuePoints=function(){};ima.AdCuePoints.prototype.getCuePoints=function(){return []};ima.ViewMode={FULLSCREEN:'fullscreen',NORMAL:'normal'};ima.OmidAccessMode={DOMAIN:'domain',FULL:'full',LIMITED:'limited'};ima.UiElements={AD_ATTRIBUTION:'adAttribution',COUNTDOWN:'countdown'};
window.google=window.google||{};window.google.ima=ima;})();`

func m3uPruneScript(args []string) string {
	if len(args) < 2 || args[1] == "" {
		return ""
	}
	re := jsRegexExpr(args[1])
	ext := ".m3u8"
	if len(args) >= 3 && strings.TrimSpace(args[2]) != "" {
		ext = strings.TrimSpace(args[2])
	}
	return "(function(){var RE=" + re + ",EXT=" + jsQuote(ext) + ";" +
		"var prune=function(t){var a=String(t).split(/\\r?\\n/),o=[];for(var i=0;i<a.length;i++){if(!RE.test(a[i]))o.push(a[i])}return o.join('\\n')};" +
		"var f=window.fetch;if(f){window.fetch=function(input,init){var u=String((input&&input.url)||input||'');var p=f.apply(this,arguments);" +
		"if(!p||!p.then||u.indexOf(EXT)<0)return p;return p.then(function(r){if(!r||!r.clone)return r;var c=r.clone();return c.text().then(function(t){" +
		"return new Response(prune(t),{status:r.status,statusText:r.statusText,headers:r.headers})},function(){return r})},function(e){throw e})}}" +
		"var o=XMLHttpRequest.prototype.open,s=XMLHttpRequest.prototype.send;if(o&&s){XMLHttpRequest.prototype.open=function(m,u){try{this.__adkU=String(u||'')}catch(e){}return o.apply(this,arguments)};" +
		"XMLHttpRequest.prototype.send=function(){var x=this;try{if((x.__adkU||'').indexOf(EXT)>=0){x.addEventListener('readystatechange',function(){if(x.readyState!==4)return;try{Object.defineProperty(x,'responseText',{value:prune(x.responseText),configurable:true})}catch(e){}})}}catch(e){}return s.apply(this,arguments)}}" +
		"})();"
}

func xmlPruneScript(args []string) string {
	if len(args) < 2 || args[1] == "" {
		return ""
	}
	xp := strings.TrimSpace(args[1])
	if strings.HasPrefix(xp, "xpath(") && strings.HasSuffix(xp, ")") {
		xp = strings.TrimSpace(xp[6 : len(xp)-1])
	}
	if xp == "" {
		return ""
	}
	ext := ".mpd"
	for _, a := range args[2:] {
		if strings.HasPrefix(strings.TrimSpace(a), ".") {
			ext = strings.TrimSpace(a)
		}
	}
	return "(function(){var XP=" + jsQuote(xp) + ",EXT=" + jsQuote(ext) + ";" +
		"var prune=function(t){try{var d=new DOMParser().parseFromString(t,'application/xml');if(!d||d.getElementsByTagName('parsererror').length)return t;" +
		"var r=document.evaluate(XP,d,null,7,null),n=[];for(var i=0;i<r.snapshotLength;i++){var x=r.snapshotItem(i);if(!x)continue;" +
		"if(x.nodeType===2&&x.ownerElement){x.ownerElement.removeAttribute(x.name)}else if(x.parentNode){x.parentNode.removeChild(x)}}" +
		"return new XMLSerializer().serializeToString(d)}catch(e){return t}};" +
		"var f=window.fetch;if(f){window.fetch=function(input,init){var u=String((input&&input.url)||input||'');var p=f.apply(this,arguments);" +
		"if(!p||!p.then||u.indexOf(EXT)<0)return p;return p.then(function(r){if(!r||!r.clone)return r;var c=r.clone();return c.text().then(function(t){" +
		"return new Response(prune(t),{status:r.status,statusText:r.statusText,headers:r.headers})},function(){return r})},function(e){throw e})}}" +
		"var o=XMLHttpRequest.prototype.open,s=XMLHttpRequest.prototype.send;if(o&&s){XMLHttpRequest.prototype.open=function(m,u){try{this.__adkU=String(u||'')}catch(e){}return o.apply(this,arguments)};" +
		"XMLHttpRequest.prototype.send=function(){var x=this;try{if((x.__adkU||'').indexOf(EXT)>=0){x.addEventListener('readystatechange',function(){if(x.readyState!==4)return;try{Object.defineProperty(x,'responseText',{value:prune(x.responseText),configurable:true})}catch(e){}})}}catch(e){}return s.apply(this,arguments)}}" +
		"})();"
}

func ensurePath(expr string) (string, string, bool) {
	expr = strings.TrimSpace(expr)
	var parts []string
	for _, p := range strings.Split(expr, ".") {
		p = strings.TrimSpace(p)
		if p == "" || strings.ContainsAny(p, "\"'\\;") {
			return "", "", false
		}
		parts = append(parts, p)
	}
	if len(parts) == 0 {
		return "", "", false
	}
	var b strings.Builder
	b.WriteString("var o=window;")
	for i := 0; i < len(parts)-1; i++ {
		q := jsQuote(parts[i])
		b.WriteString("try{o=o[" + q + "]||(o[" + q + "]={})}catch(e){}")
	}
	return b.String(), jsQuote(parts[len(parts)-1]), true
}

func setScript(args []string) string {
	if len(args) < 3 || args[1] == "" {
		return ""
	}
	pre, key, ok := ensurePath(args[1])
	if !ok {
		return ""
	}
	v := jsValue(args[2])
	return "(function(){" + pre + ";try{Object.defineProperty(o," + key + ",{configurable:true,get:function(){return " + v +
		"},set:function(nv){try{Object.defineProperty(o," + key + ",{value:nv,writable:true,configurable:true})}catch(e){}}})}catch(e){try{o[" + key + "]=" + v + "}catch(e2){}}})();"
}

func spoofCSSScript(args []string) string {
	if len(args) < 4 || args[1] == "" || args[2] == "" {
		return ""
	}
	rule := args[1] + "{" + args[2] + ":" + args[3] + " !important}"
	return "(function(){try{var s=document.createElement('style');s.textContent=" + jsQuote(rule) +
		";(document.head||document.documentElement).appendChild(s)}catch(e){}})();"
}

func hrefSanitizerScript(args []string) string {
	if len(args) < 3 || args[1] == "" || args[2] == "" {
		return ""
	}
	b64 := "false"
	if len(args) >= 4 && strings.EqualFold(strings.TrimSpace(args[3]), "base64decode") {
		b64 = "true"
	}
	return "(function(){var SEL=" + jsQuote(args[1]) + ",PA=" + jsQuote(args[2]) + ",B64=" + b64 + ";" +
		"var fix=function(){try{var a=document.querySelectorAll(SEL);for(var i=0;i<a.length;i++){var e=a[i],u=e.getAttribute('href')||'',q=u.indexOf('?');if(q<0)continue;" +
		"var v=new URLSearchParams(u.slice(q+1)).get(PA);if(!v)continue;if(B64){try{v=decodeURIComponent(escape(atob(v)))}catch(x){}}" +
		"try{e.href=v}catch(x){e.setAttribute('href',v)}}}catch(e){}};" +
		"if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',fix);else fix();setTimeout(fix,800);setTimeout(fix,2000);})();"
}

func preventInnerHTMLScript(args []string) string {
	sel, needle := "", ""
	if len(args) >= 3 {
		sel, needle = args[1], args[2]
	} else if len(args) == 2 {
		needle = args[1]
	}
	if needle == "" {
		return ""
	}
	return "(function(){var SEL=" + jsQuote(sel) + ",NEEDLE=" + jsQuote(needle) + ";" +
		"var D=Object.getOwnPropertyDescriptor(Element.prototype,'innerHTML');if(!D||!D.set)return;" +
		"Object.defineProperty(Element.prototype,'innerHTML',{configurable:true,get:D.get,set:function(v){" +
		"try{if((!SEL||this.matches(SEL))&&String(v).indexOf(NEEDLE)>=0)return}catch(e){}return D.set.call(this,v)}});})();"
}

func noAdBlockDetectorScript(kind string) string {
	names := []string{"bab", "BlockAdBlock", "blockAdBlock"}
	if kind == "fab" {
		names = []string{"fab", "FuckAdBlock", "fuckAdBlock"}
	}
	return "(function(){var N=" + jsArray(names) + ";var fake={onDetected:function(){},onNotDetected:function(c){try{if(c)c()}catch(e){}},check:function(){},clearEvent:function(){},setOption:function(){},setOptions:function(){},_options:{}};" +
		"var C=function(){return fake};C.prototype=fake;for(var k in fake){try{C[k]=fake[k]}catch(e){}}" +
		"for(var i=0;i<N.length;i++){try{if(!window[N[i]])window[N[i]]=C}catch(e){}}})();"
}

const preventRefreshScript = "(function(){var r=function(){};try{Object.defineProperty(window.location,'reload',{value:r,configurable:true})}catch(e){try{window.location.reload=r}catch(e2){}}})();"

func closeWindowScript(args []string) string {
	if len(args) < 2 || args[1] == "" {
		return ""
	}
	return "(function(){try{if(" + jsRegexExpr(args[1]) + ".test(location.href))setTimeout(function(){try{window.close()}catch(e){}},0)}catch(e){}})();"
}

func trustedClickScript(args []string) string {
	if len(args) < 2 || args[1] == "" {
		return ""
	}
	return "(function(){var SEL=" + jsQuote(args[1]) + ",n=0;var go=function(){try{var e=document.querySelector(SEL);if(e){e.click();return true}}catch(x){}return false};" +
		"if(go())return;var t=setInterval(function(){if(go()||++n>25)clearInterval(t)},200);})();"
}

func preventCanvasScript(args []string) string {
	typ := ""
	if len(args) >= 2 {
		typ = strings.TrimSpace(args[1])
	}
	return "(function(){var g=HTMLCanvasElement.prototype.getContext;if(!g)return;HTMLCanvasElement.prototype.getContext=function(t){" +
		"try{if(" + jsQuote(typ) + "===''||String(t)=== " + jsQuote(typ) + ")return null}catch(e){}return g.apply(this,arguments)}})();"
}
