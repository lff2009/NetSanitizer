package ca

import (
	"crypto/tls"
	"path/filepath"
	"testing"
	"time"
)

func TestUpstreamMetaIssuedLeaf(t *testing.T) {
	dir := t.TempDir()
	a, err := LoadOrCreate(filepath.Join(dir, "ca"), 16, time.Hour, "ecdsa")
	if err != nil {
		t.Fatal(err)
	}
	a.SetUpstreamMeta(func(host string) *UpstreamMeta {
		if host != "www.example.com" {
			return nil
		}
		return &UpstreamMeta{
			CommonName:         "example.com",
			DNSNames:           []string{"example.com", "*.example.com"},
			Organization:       []string{"Example Org"},
			OrganizationalUnit: []string{"Edge"},
		}
	})
	cert, err := a.GetCertificate(&tls.ClientHelloInfo{
		ServerName:       "www.example.com",
		SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
	})
	if err != nil {
		t.Fatal(err)
	}
	if cert.Leaf == nil {
		t.Fatal("leaf not parsed")
	}
	if cert.Leaf.Subject.CommonName != "example.com" {
		t.Fatalf("common name = %q", cert.Leaf.Subject.CommonName)
	}
	if len(cert.Leaf.Subject.Organization) != 1 || cert.Leaf.Subject.Organization[0] != "Example Org" {
		t.Fatalf("organization = %#v", cert.Leaf.Subject.Organization)
	}
	found := false
	for _, name := range cert.Leaf.DNSNames {
		if name == "www.example.com" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("SNI missing from SAN: %#v", cert.Leaf.DNSNames)
	}
}

func TestCacheTTLReissues(t *testing.T) {
	dir := t.TempDir()
	a, err := LoadOrCreate(filepath.Join(dir, "ca"), 16, time.Hour, "ecdsa")
	if err != nil {
		t.Fatal(err)
	}
	a.SetCacheTTL(time.Millisecond)
	calls := 0
	a.SetUpstreamMeta(func(string) *UpstreamMeta {
		calls++
		return nil
	})
	hello := &tls.ClientHelloInfo{ServerName: "ttl.example.com", SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256}}
	if _, err := a.GetCertificate(hello); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)
	if _, err := a.GetCertificate(hello); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("upstream calls = %d, want 2", calls)
	}
}
