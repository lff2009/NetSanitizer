package main

import "testing"

func TestIsDFIInfraHost(t *testing.T) {
	for _, host := range []string{"dns.alidns.com", "DOH.ALIDNS.COM.", "dns.google", "use-application-dns.net"} {
		if !isDFIInfraHost(host) {
			t.Fatalf("%q should be treated as DFI infra host", host)
		}
	}
	for _, host := range []string{"ads.example.com", "dns.alidns.com.evil.com", "m.dns.google.cn"} {
		if isDFIInfraHost(host) {
			t.Fatalf("%q should not be treated as DFI infra host", host)
		}
	}
}
