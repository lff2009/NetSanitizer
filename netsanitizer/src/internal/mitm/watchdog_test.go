package mitm

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log"
	"testing"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/config"
	"github.com/netsanitizer/netsanitizer/internal/policy"
)

func newWatchdogTestServer() *Server {
	return &Server{
		cfg:       &config.Runtime{SiteWatchdog: true, UpstreamMITMDetect: true},
		log:       log.New(io.Discard, "", 0),
		watchdog:  map[string]*siteWindow{},
		mitmHosts: map[string]string{},
	}
}

func TestSiteWatchdogTripsOnRepeatedTLSFailure(t *testing.T) {
	s := newWatchdogTestServer()
	host := "broken.example.com"
	s.noteSiteAttempt(host)
	s.noteSiteFailure(host, "tls")
	s.noteSiteAttempt(host)
	s.noteSiteFailure(host, "tls")

	if got := s.watchdogEvents.Load(); got != 1 {
		t.Fatalf("events=%d want 1", got)
	}
	reason, ok := s.sitePassthroughFor(host)
	if !ok || reason != "watchdog:tls" {
		t.Fatalf("passthrough=%q,%v want watchdog:tls,true", reason, ok)
	}
	if _, ok := s.sitePassthroughFor("other.example.com"); ok {
		t.Fatal("unrelated host must not be tripped")
	}
}

func TestSiteWatchdogSharesTLSPassthroughWithPolicy(t *testing.T) {
	s := newWatchdogTestServer()
	s.pol = policy.New("all", nil, nil, true, 5, 4*time.Hour, "")
	host := "learn.example.com"
	s.noteSiteFailure(host, "tls")
	s.noteSiteFailure(host, "tls")
	if d := s.pol.Decide("192.168.1.2", host); d.Action != policy.Passthrough || d.Reason != "learn:pinning-or-mtls" {
		t.Fatalf("watchdog did not share learned passthrough: %+v", d)
	}
}

func TestSiteWatchdogDoesNotTripOn4xx(t *testing.T) {
	s := newWatchdogTestServer()
	host := "edge.example.com"
	// CDN/更新服务的 4xx 是正常业务，不能把整站直通。即使 100% 4xx 且
	// 请求数远超样本门槛，也必须保持解密。
	for i := 0; i < 100; i++ {
		s.noteSiteAttempt(host)
		s.noteSiteFailure(host, "4xx")
	}
	if _, ok := s.sitePassthroughFor(host); ok {
		t.Fatal("4xx must never trip the site watchdog")
	}
}

func TestSiteWatchdogTripsOnSustainedStatusRate(t *testing.T) {
	s := newWatchdogTestServer()
	host := "bad.example.com"
	for i := 0; i < 20; i++ {
		s.noteSiteAttempt(host)
	}
	for i := 0; i < 12; i++ {
		s.noteSiteFailure(host, "5xx")
	}
	if reason, ok := s.sitePassthroughFor(host); !ok || reason != "watchdog:5xx" {
		t.Fatalf("passthrough=%q,%v want watchdog:5xx,true", reason, ok)
	}
}

func TestSiteWatchdogExpires(t *testing.T) {
	s := newWatchdogTestServer()
	host := "expire.example.com"
	s.tripSite(host, "test")
	s.watchdogMu.Lock()
	s.watchdog[host].Until = time.Now().Add(-time.Second)
	s.watchdogMu.Unlock()
	if _, ok := s.sitePassthroughFor(host); ok {
		t.Fatal("expired trip must clear")
	}
}

func TestUpperMITMVendor(t *testing.T) {
	cases := []struct {
		name   string
		cert   *x509.Certificate
		vendor string
		ok     bool
	}{
		{
			name:   "bitdefender",
			cert:   &x509.Certificate{Issuer: pkix.Name{CommonName: "Bitdefender Personal CA.Endpoint0000"}},
			vendor: "bitdefender", ok: true,
		},
		{
			name:   "adguard",
			cert:   &x509.Certificate{Issuer: pkix.Name{CommonName: "AdGuard Personal CA"}},
			vendor: "adguard", ok: true,
		},
		{
			name:   "private-inspection",
			cert:   &x509.Certificate{Issuer: pkix.Name{CommonName: "Acme SSL Inspection CA"}},
			vendor: "private-ca", ok: true,
		},
		{
			name:   "netsanitizer-self",
			cert:   &x509.Certificate{Issuer: pkix.Name{CommonName: "NetSanitizer Local CA"}},
			vendor: "", ok: false,
		},
		{
			name:   "public-ca",
			cert:   &x509.Certificate{Issuer: pkix.Name{CommonName: "DigiCert TLS RSA SHA256 2020 CA1", Organization: []string{"DigiCert Inc"}}},
			vendor: "", ok: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v, ok := upperMITMVendor(tc.cert)
			if v != tc.vendor || ok != tc.ok {
				t.Fatalf("got %q,%v want %q,%v", v, ok, tc.vendor, tc.ok)
			}
		})
	}
}

func TestUpstreamMITMTripsHost(t *testing.T) {
	s := newWatchdogTestServer()
	leaf := &x509.Certificate{Issuer: pkix.Name{CommonName: "Bitdefender Personal CA.Endpoint0000"}}
	s.noteUpstreamMITM("multi.example.com", &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}})
	if got := s.mitmEvents.Load(); got != 1 {
		t.Fatalf("mitm events=%d want 1", got)
	}
	if got := s.mitmHosts["multi.example.com"]; got != "bitdefender" {
		t.Fatalf("vendor=%q want bitdefender", got)
	}
	reason, ok := s.sitePassthroughFor("multi.example.com")
	if !ok || reason != "watchdog:upstream-mitm:bitdefender" {
		t.Fatalf("passthrough=%q,%v", reason, ok)
	}
}
