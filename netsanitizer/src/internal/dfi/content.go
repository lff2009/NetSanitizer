package dfi

import "strings"

// contentHostSuffixes 是明确的内容/API/CDN 域。它们的流量形状与广告高度重叠，
// 且经常因为某一条广告 path 被 URL 规则命中而把整域带进正样本。
// DFI 在没有请求级 path 证据前，把这些 host 统一标成 hard-negative，
// 避免 api.bilibili.com、s1.hdslb.com 这类核心 API 污染 holdout。
var contentHostSuffixes = []string{
	".hdslb.com", ".bilivideo.com", ".bilibili.com",
	".doubao.com", ".feishu.cn", ".larkoffice.com",
	".douyin.com", ".iesdouyin.com", ".douyinvod.com",
	".byteimg.com", ".pstatp.com", ".ixigua.com", ".ixiguavideo.com",
	".snssdk.com", ".amemv.com", ".huoshan.com", ".zjcdn.com",
	".adguard.org", ".kafan.cn", ".hicloud.com",
}

// contentHostExact 是精确内容域，用于不带后缀的短域名。
var contentHostExact = map[string]bool{
	"bilibili.com": true,
	"douyin.com":   true,
	"doubao.com":   true,
	"feishu.cn":    true,
	"ixigua.com":   true,
	"huoshan.com":  true,
}

// infraHostExact 是“被其它引擎拦了但不应当作广告正样本”的基础设施/系统域。
// 典型是 DoH、浏览器安全列表、系统更新、账号与代码托管；它们被 SNI/DNS
// 规则拦截往往只是策略性阻断，流形状和广告完全不同。
var infraHostExact = map[string]bool{
	"www.google.com": true, "google.com": true, "accounts.google.com": true,
	"www.gstatic.com": true, "gstatic.com": true,
	"googleapis.com": true, "www.googleapis.com": true,
	"safebrowsing.googleapis.com": true, "safebrowsing.google.com": true,
	"dns.google": true, "doh.pub": true, "dns.qq.com": true,
	"cloudflare.com": true, "www.cloudflare.com": true,
	"apple.com": true, "www.apple.com": true, "icloud.com": true,
	"microsoft.com": true, "www.microsoft.com": true,
	"windows.net": true, "msftconnecttest.com": true,
	"github.com": true, "api.github.com": true,
	"amazon.com": true, "www.amazon.com": true,
	"ocsp.globalsign.com": true, "globalsign.com": true,
	"ocsp.digicert.com": true, "digicert.com": true,
	"ocsp.sectigo.com": true, "sectigo.com": true,
	"ocsp.letsencrypt.org": true, "letsencrypt.org": true,
}

var infraHostSuffixes = []string{
	".googleapis.com", ".gstatic.com", ".googleusercontent.com",
	".cloudflare.com", ".cloudflare.net", ".icloud.com",
	".microsoft.com", ".windows.net", ".githubusercontent.com",
	".amazonaws.com", ".globalsign.com", ".digicert.com",
	".sectigo.com", ".letsencrypt.org",
}

// IsInfraHost 判断 host 是否属于基础设施/系统域。DFI 训练和在线标签
// 都必须先排除它们，否则策略性阻断会被学成广告正例。
func IsInfraHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return false
	}
	if infraHostExact[host] {
		return true
	}
	for _, suf := range infraHostSuffixes {
		if host == strings.TrimPrefix(suf, ".") || strings.HasSuffix(host, suf) {
			return true
		}
	}
	return false
}

// IsContentHost 判断 host 是否属于正常内容/API/CDN 域。只做后缀匹配，
// 广告子域（如 *-ad.qznovelvod.com）不会被误判为内容域。
func IsContentHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return false
	}
	if contentHostExact[host] {
		return true
	}
	for _, suf := range contentHostSuffixes {
		if host == strings.TrimPrefix(suf, ".") || strings.HasSuffix(host, suf) {
			return true
		}
	}
	return false
}
