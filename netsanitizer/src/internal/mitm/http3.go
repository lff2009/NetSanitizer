package mitm

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/orchestrator"
	"github.com/netsanitizer/netsanitizer/internal/policy"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

var errH3Passthrough = errors.New("h3 passthrough")

// ListenAndServeH3 启动 HTTP/3 MITM 监听。客户端看到的仍然是 UDP/443：
// init 脚本用 nft 的 nat redirect 把 LAN 侧 UDP/443 导到本机 quic_port，
// HTTP/3 的 :authority/SNI 提供目标域名，代理再以 HTTP/2 回源。
//
// 这里刻意不做「上游 HTTP/3」：H3 回源会复用源站 QUIC，遇到 ECH/证书固定/
// 代理链时边界很多；先终止客户端 H3，再用成熟的 TCP 上游链路，过滤逻辑与
// HTTP/2 完全共用。
func (s *Server) ListenAndServeH3(addr string) error {
	if addr == "" {
		addr = "[::]:18443"
	}
	// h3Base 是不带 GetConfigForClient 的最终配置，避免回调返回自身后再次触发。
	// 关键：GetConfigForClient 返回的配置会替换外层配置参与 ALPN 协商，
	// 必须自己带上 "h3"；只靠外层 http3.ConfigureTLSConfig 不够，否则
	// QUIC 连接建立后 ALPN 协商失败，表现为 h3_conns 增长但 h3_requests 恒为 0。
	h3Base := &tls.Config{
		MinVersion:     tls.VersionTLS13,
		NextProtos:     []string{"h3"},
		GetCertificate: s.ca.GetCertificate,
	}
	tlsConf := &tls.Config{}
	// H3 在握手时就已完成解密，请求阶段再发现 passthrough 已经无法回退原始
	// QUIC；因此按 SNI 先做一次 host 级策略判断，明确的直通主机直接让 H3
	// 握手失败，迫使支持 H3 的浏览器回落 TCP，再走完整的 TCP 策略与直通链路。
	// 注意：quic_mode=mitm 本身就是显式的 H3 MITM 开关，smart 模式下的
	// default:smart-no-rule 不再拒绝 H3；否则普通站点永远进不了 serveH3。
	// 客户端级策略无法在 TLS 回调里拿到远端 IP，仍由 serveH3 的请求级判断兜底。
	tlsConf.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		host := strings.ToLower(strings.TrimSuffix(hello.ServerName, "."))
		if err := s.h3Admit(host); err != nil {
			// 显式 passthrough 是设计内的 TCP 回退，不是握手失败；只有缺 SNI
			// 和其他准入错误才计入 h3_handshake_failed。
			if !errors.Is(err, errH3Passthrough) {
				s.stats.H3HandshakeFail.Add(1)
			}
			return nil, err
		}
		return h3Base, nil
	}
	srv := &http3.Server{
		Addr: addr,
		// 客户端实际连的是 443，18443 只是本机监听端口；Alt-Svc 必须写回 443。
		Port:      443,
		TLSConfig: http3.ConfigureTLSConfig(tlsConf),
		QUICConfig: &quic.Config{
			MaxIdleTimeout: 60 * time.Second,
			// 0-RTT 会带来重放窗口，MITM 场景不需要这点首包优化。
			Allow0RTT: false,
		},
		IdleTimeout: 60 * time.Second,
		Handler:     http.HandlerFunc(s.serveH3),
		ConnContext: func(ctx context.Context, _ quic.Connection) context.Context {
			s.stats.H3Conns.Add(1)
			return ctx
		},
	}
	s.log.Printf("http3 listening on %s (client-facing udp/443)", addr)
	err := srv.ListenAndServe()
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		s.stats.H3Errors.Add(1)
	}
	return fmt.Errorf("http3 serve: %w", err)
}

func (s *Server) h3Admit(host string) error {
	if host == "" {
		s.h3Note("", "missing-sni")
		return fmt.Errorf("h3: missing sni")
	}
	dec := s.pol.Decide("", host)
	// smart 模式下 H3 必须与 H1/H2 共用同一份准入仲裁：普通站点直通，
	// 只有规则/媒体/语义证据允许的 host 才终止 QUIC。非 smart 模式仍保留
	// quic_mode=mitm 的显式终止语义，避免改变既有部署行为。
	if !strings.EqualFold(s.cfg.DecryptMode, "smart") {
		dec = h3PolicyDecision(dec)
	}
	if reason, ok := s.sitePassthroughFor(host); ok && dec.Action != policy.Block {
		dec = policy.Decision{Action: policy.Passthrough, Reason: reason}
	}
	s.h3Note(host, dec.Reason)
	if dec.Action == policy.Passthrough {
		s.stats.H3Passthrough.Add(1)
		s.log.Printf("h3 handshake passthrough %s (%s)", host, dec.Reason)
		return fmt.Errorf("%w: %s", errH3Passthrough, host)
	}
	// 阻断必须在 QUIC 握手阶段完成：若先放行握手、再在 serveH3 返回 403，
	// 客户端已经建立了 H3 连接，广告配置/首包可能已被下载。这里让握手失败，
	// 迫使支持 H3 的客户端回落 TCP，再走同一套 SNI/URL 阻断。
	if dec.Action == policy.Block {
		s.stats.H3HandshakeFail.Add(1)
		s.log.Printf("h3 handshake block %s (%s)", host, dec.Reason)
		return fmt.Errorf("h3 policy block: %s", dec.Reason)
	}
	s.stats.H3Admitted.Add(1)
	return nil
}

// h3PolicyDecision 把 H3 的 smart 默认直通收敛为解密。
// quic_mode=mitm 是显式的 H3 终止开关；这里只保留明确的 block/passthrough
// （域名、客户端、builtin、learned），不再让 smart-no-rule 在证书前拒绝握手。
func h3PolicyDecision(dec policy.Decision) policy.Decision {
	if dec.Action == policy.Passthrough && strings.HasPrefix(dec.Reason, "default:smart") {
		return policy.Decision{Action: policy.Decrypt, Reason: "h3:mitm-smart"}
	}
	return dec
}

func (s *Server) h3Note(host, reason string) {
	s.h3Mu.Lock()
	s.h3LastSNI = host
	s.h3LastReason = reason
	s.h3Mu.Unlock()
}

func (s *Server) h3Last() (string, string) {
	s.h3Mu.Lock()
	defer s.h3Mu.Unlock()
	return s.h3LastSNI, s.h3LastReason
}

func (s *Server) h3RequestNote(host, reason string) {
	s.h3Mu.Lock()
	s.h3LastReqHost = host
	s.h3LastReqReason = reason
	s.h3LastReqAt = time.Now().UTC().Format(time.RFC3339)
	s.h3Mu.Unlock()
}

func (s *Server) h3LastReq() (string, string, string) {
	s.h3Mu.Lock()
	defer s.h3Mu.Unlock()
	return s.h3LastReqHost, s.h3LastReqReason, s.h3LastReqAt
}

func (s *Server) serveH3(w http.ResponseWriter, r *http.Request) {
	s.stats.H3Requests.Add(1)
	s.stats.H3RequestStarted.Add(1)
	defer s.stats.H3RequestsDone.Add(1)

	host := hostOnly(r.Host)
	if host == "" {
		host = hostOnly(r.URL.Host)
	}
	clientIP := hostOnly(r.RemoteAddr)
	if clientIP == "" {
		if a, ok := r.Context().Value(http3.RemoteAddrContextKey).(net.Addr); ok {
			clientIP = hostOnly(a.String())
		}
	}
	if host == "" {
		s.stats.H3Errors.Add(1)
		http.Error(w, "http3 missing authority", http.StatusBadRequest)
		return
	}

	// H3 与 TCP 共用同一套策略。quic_mode=mitm 显式接管 H3 时，
	// default:smart-no-rule 不再视为直通；明确的 passthrough 才回退 TCP。
	dec := h3PolicyDecision(s.pol.Decide(clientIP, host))
	if reason, ok := s.sitePassthroughFor(host); ok && dec.Action != policy.Block {
		dec = policy.Decision{Action: policy.Passthrough, Reason: reason}
	}
	s.h3RequestNote(host, dec.Reason)
	switch dec.Action {
	case policy.Block:
		s.stats.Block.Add(1)
		action := "POLICY-BLOCK-H3"
		if strings.HasPrefix(dec.Reason, "sni:") {
			s.stats.SNIBlock.Add(1)
			action = "SNI-BLOCK-H3"
		}
		s.stats.BlockedURLs.Add(1)
		s.logHit(clientIP, host, dec.Reason, action)
		s.recordHit(Hit{
			Time:   time.Now().Format("15:04:05"),
			Host:   host,
			URL:    "https://" + host + "/",
			Rule:   dec.Reason,
			Client: clientIP,
			Kind:   "policy",
			Engine: string(orchestrator.EnginePolicy),
		})
		http.Error(w, "blocked by netsanitizer", http.StatusForbidden)
		return
	case policy.Passthrough:
		// 握手成功后才发现客户端级直通，无法再把已终止的 QUIC 还原为原始
		// 隧道；返回 421 让支持重试的客户端换 TCP 连接。
		s.stats.H3Passthrough.Add(1)
		s.stats.Passthrough.Add(1)
		s.logHit(clientIP, host, dec.Reason, "PASS-H3")
		http.Error(w, "http3 passthrough; retry over tcp", http.StatusMisdirectedRequest)
		return
	}

	s.stats.Decrypt.Add(1)
	// allowRewrite=false 对应 url-only：只做 URL 级规则，不缓冲响应体。
	s.serveHTTP(w, r, host, clientIP, 443, dec.Action != policy.DecryptURL)
}
