package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	rulepkg "github.com/netsanitizer/netsanitizer/internal/rules"
)

func main() {
	// 从 rust-only 清单里取完整规则（这些是 Go 没计、Rust 计了的）
	targets := []string{
		"$webrtc,",
		"GL_UI4",
		"googletagservices.com/tag/js/gpt.js$domain=allestoringen",
		"itv.com/itv/tserver",
		"pagead2.googlesyndication.com/pagead/js/adsbygoogle.js$domain=smallseotools",
		"tab.gladly.io",
		"translate.googleapis.com/element/",
	}
	seen := map[string]bool{}
	f, _ := os.Open(`C:\Users\lff20\AppData\Local\DoubaoWork\User Data\Default\.doubaowork\agent_mode\workspace\.sessions\38457143496569602\agents\m_0cwGvd8Vr8G\rrust-net5.txt`)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 4*1024*1024)
	for sc.Scan() {
		l := sc.Text()
		for _, t := range targets {
			if strings.Contains(l, t) && !seen[l] {
				seen[l] = true
				s := rulepkg.New()
				s.AddLine(l)
				s.Finalize()
				status := fmt.Sprintf("net=%d", s.CountNet())
				if s.CountRejected() > 0 {
					status += fmt.Sprintf(" rej=%d", s.CountRejected())
				}
				fmt.Printf("%s  <-  %s\n", status, l)
			}
		}
	}
	// go-only 3 条
	for _, l := range []string{
		".gif|$domain=/87[0-9]{2}ck\\.cc/",
		"728x90.jpg|",
		"||thegay.com^$csp=default-src 'self' *.ahcdn.com fonts.gstatic.com https://thegay.com 'unsafe-inline' data: blob:",
	} {
		s := rulepkg.New()
		s.AddLine(l)
		s.Finalize()
		fmt.Printf("net=%d rej=%d  <-  %s\n", s.CountNet(), s.CountRejected(), l)
	}
}
