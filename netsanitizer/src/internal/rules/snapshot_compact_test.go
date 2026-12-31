package rules

import (
	"path/filepath"
	"testing"
	"unsafe"
)

func TestNetRuleCompactLayout(t *testing.T) {
	if got := unsafe.Sizeof(NetRule{}); got > 192 {
		t.Fatalf("NetRule regressed to %d bytes, want <=192", got)
	} else {
		t.Logf("NetRule=%d bytes", got)
	}
	basic, ok := parseNetRule("||ads.example.com^")
	if !ok || basic.NetRuleOptions != emptyNetRuleOptions {
		t.Fatal("optionless rule must share empty options")
	}
	withOptions, ok := parseNetRule("||ads.example.com^$domain=example.com")
	if !ok || withOptions.NetRuleOptions == nil || withOptions.NetRuleOptions == emptyNetRuleOptions {
		t.Fatal("scoped rule must own sparse options")
	}
}

func TestCompactSnapshotNetDeduplicatesSharedRule(t *testing.T) {
	r, _ := parseNetRule("||ads.example.com^")
	net, host, generic := compactSnapshotNet(map[string][]*NetRule{"ads.example.com": {r}}, []*NetRule{r})
	if len(net) != 1 || len(host["ads.example.com"]) != 1 || len(generic) != 1 {
		t.Fatalf("net=%d host=%v generic=%v", len(net), host, generic)
	}
	if host["ads.example.com"][0] != generic[0] {
		t.Fatal("shared rule was encoded more than once")
	}
}

func TestSnapshotV2RoundTripSparseOptions(t *testing.T) {
	rs := New()
	rs.AddLine("||basic.example.com^$important")
	rs.AddLine("||ads.example.com^$script,domain=foo.com|~bar.com,method=GET|POST,removeparam=utm_,cookie=tracker,jsonprune=ad")
	rs.AddLine("||csp.example.com^$csp=script-src-self")
	rs.AddLine("||permissions.example.com^$permissions=geolocation")
	rs.Finalize()
	path := filepath.Join(t.TempDir(), "rules.bin")
	if err := rs.Save(path); err != nil {
		t.Fatal(err)
	}
	loaded := New()
	if err := loaded.LoadSnapshot(path); err != nil {
		t.Fatal(err)
	}
	if got := loaded.netHost["basic.example.com"]; len(got) != 1 || got[0].NetRuleOptions != emptyNetRuleOptions {
		t.Fatalf("empty options were not shared after load: %+v", got)
	}
	got := loaded.netHost["ads.example.com"]
	if len(got) != 1 {
		t.Fatalf("scoped rule missing: %+v", loaded.netHost)
	}
	r := got[0]
	if len(r.Methods) != 2 || len(r.DomainsPos) != 1 || len(r.DomainsNeg) != 1 ||
		len(r.RemoveParams) != 1 || len(r.RemoveCookies) != 1 || len(r.JSONPrune) != 1 || r.TypeMask != TypeScript {
		t.Fatalf("sparse options changed after round trip: %+v", r.NetRuleOptions)
	}
	if got := loaded.netHost["csp.example.com"]; len(got) != 1 || got[0].CSP == "" {
		t.Fatal("CSP option lost after snapshot round trip")
	}
	if got := loaded.netHost["permissions.example.com"]; len(got) != 1 || got[0].Permissions == "" {
		t.Fatal("permissions option lost after snapshot round trip")
	}
}
