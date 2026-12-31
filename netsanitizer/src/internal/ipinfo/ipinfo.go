// Package ipinfo 提供基于本地 ip2region xdb 的 IP 归属查询。
//
// 它不访问外网，只读本机数据库；查询结果用于 LuCI 的 C2 外联展示。
package ipinfo

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/netsanitizer/netsanitizer/internal/ipinfo/xdb"
)

// Info 是 ip2region 的一段归属信息。
type Info struct {
	Country     string `json:"country,omitempty"`
	Province    string `json:"province,omitempty"`
	City        string `json:"city,omitempty"`
	ISP         string `json:"isp,omitempty"`
	CountryCode string `json:"country_code,omitempty"`
}

// Resolver 是本地 xdb 查询器；xdb.Searcher 本身不是并发安全的，
// 这里用互斥锁保护，C2 每次刷新只会查少量 IP，开销可以忽略。
type Resolver struct {
	mu       sync.Mutex
	searcher *xdb.Searcher
	path     string
}

// Open 打开 ip2region v4 xdb 文件，并缓存向量索引，避免每次查询都读索引。
func Open(path string) (*Resolver, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Size() < 1<<20 {
		return nil, fmt.Errorf("ip2region db too small: %s", path)
	}
	vIndex, err := xdb.LoadVectorIndexFromFile(path)
	if err != nil {
		return nil, fmt.Errorf("load vector index: %w", err)
	}
	s, err := xdb.NewWithVectorIndex(xdb.IPv4, path, vIndex)
	if err != nil {
		return nil, fmt.Errorf("open xdb: %w", err)
	}
	return &Resolver{searcher: s, path: path}, nil
}

// Close 释放 xdb 文件句柄。
func (r *Resolver) Close() {
	if r == nil || r.searcher == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.searcher.Close()
	r.searcher = nil
}

// Path 返回当前数据库路径。
func (r *Resolver) Path() string {
	if r == nil {
		return ""
	}
	return r.path
}

// Lookup 查询 IPv4 归属；失败时返回空 Info，不阻断调用方。
func (r *Resolver) Lookup(ip string) Info {
	if r == nil || r.searcher == nil {
		return Info{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.searcher == nil {
		return Info{}
	}
	raw, err := r.searcher.Search(strings.TrimSpace(ip))
	if err != nil || raw == "" {
		return Info{}
	}
	return parseRegion(raw)
}

// Label 返回紧凑展示名，例如“腾讯云 · 上海”“中国电信 · 温州”。
func (r *Resolver) Label(ip string) string {
	return r.Lookup(ip).Label()
}

func parseRegion(raw string) Info {
	parts := strings.Split(raw, "|")
	for i := range parts {
		parts[i] = clean(parts[i])
	}
	var info Info
	if len(parts) >= 5 && isCountryCode(parts[4]) {
		// v4 xdb: 国家|省份|城市|ISP|国家代码
		info.Country, info.Province, info.City, info.ISP, info.CountryCode = parts[0], parts[1], parts[2], parts[3], parts[4]
	} else if len(parts) >= 5 {
		// 旧 v2 xdb: 国家|区域|省份|城市|ISP
		info.Country, info.Province, info.City, info.ISP = parts[0], parts[2], parts[3], parts[4]
	} else if len(parts) == 4 {
		info.Country, info.Province, info.City, info.ISP = parts[0], parts[1], parts[2], parts[3]
	} else if len(parts) >= 3 {
		info.Country, info.Province, info.City = parts[0], parts[1], parts[2]
	} else if len(parts) >= 1 {
		info.Country = parts[0]
	}
	return info
}

func clean(s string) string {
	s = strings.TrimSpace(s)
	if s == "0" || s == "-" {
		return ""
	}
	return s
}

func isCountryCode(s string) bool {
	if len(s) != 2 {
		return false
	}
	for _, r := range s {
		if r > unicode.MaxASCII || !unicode.IsLetter(r) {
			return false
		}
	}
	return true
}

// Label 生成供应商 + 城市的展示名。
func (i Info) Label() string {
	vendor := vendorName(i.ISP)
	loc := i.Location()
	if vendor == "" {
		return loc
	}
	if loc == "" {
		return vendor
	}
	return vendor + " · " + loc
}

// Location 只保留一个城市/省份，避免“上海市 · 上海”重复。
func (i Info) Location() string {
	country := strings.TrimSpace(i.Country)
	city := shortPlace(i.City)
	province := shortPlace(i.Province)
	if country == "中国" || strings.EqualFold(country, "China") {
		if city != "" {
			return city
		}
		if province != "" {
			return province
		}
		return "中国"
	}
	parts := make([]string, 0, 2)
	if country != "" {
		parts = append(parts, country)
	}
	loc := city
	if loc == "" {
		loc = province
	}
	if loc != "" && !strings.EqualFold(loc, country) {
		parts = append(parts, loc)
	}
	return strings.Join(parts, " · ")
}

func shortPlace(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || s == "0" {
		return ""
	}
	s = strings.TrimSuffix(s, "市")
	s = strings.TrimSuffix(s, "省")
	return strings.TrimSpace(s)
}

func vendorName(isp string) string {
	isp = strings.TrimSpace(isp)
	if isp == "" {
		return ""
	}
	low := strings.ToLower(isp)
	switch {
	case strings.Contains(isp, "腾讯") || strings.Contains(low, "tencent"):
		return "腾讯云"
	case strings.Contains(isp, "阿里") || strings.Contains(low, "alibaba") || strings.Contains(low, "aliyun"):
		return "阿里云"
	case strings.Contains(isp, "华为") || strings.Contains(low, "huawei"):
		return "华为云"
	case strings.Contains(isp, "百度") || strings.Contains(low, "baidu"):
		return "百度云"
	case strings.Contains(isp, "字节") || strings.Contains(low, "bytedance"):
		return "字节跳动"
	case strings.Contains(isp, "电信") || strings.Contains(low, "telecom") || strings.Contains(low, "chinanet"):
		return "中国电信"
	case strings.Contains(isp, "联通") || strings.Contains(low, "unicom"):
		return "中国联通"
	case strings.Contains(isp, "移动") || strings.Contains(low, "cmcc") || strings.Contains(low, "mobile"):
		return "中国移动"
	case strings.Contains(isp, "教育") || strings.Contains(low, "cernet"):
		return "教育网"
	case strings.Contains(low, "amazon") || strings.Contains(low, "aws"):
		return "AWS"
	case strings.Contains(low, "google"):
		return "Google Cloud"
	case strings.Contains(low, "microsoft") || strings.Contains(low, "azure"):
		return "Azure"
	case strings.Contains(low, "cloudflare"):
		return "Cloudflare"
	}
	if utf8.RuneCountInString(isp) > 18 {
		runes := []rune(isp)
		return string(runes[:18])
	}
	return isp
}
