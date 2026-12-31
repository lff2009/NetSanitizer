package rules

import (
	"bytes"
	"encoding/gob"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSnapshotV3RoundTripAndMagic(t *testing.T) {
	rs := New()
	rs.AddLine("@@||ads.example.com^")
	rs.AddLine("||ads.example.com^$important")
	rs.AddLine("||cdn.example.com/tracking/$script,removeparam=utm_")
	rs.AddLine("||basic.example.net^")
	rs.Finalize()
	path := filepath.Join(t.TempDir(), "rules-v3.bin")
	if err := rs.Save(path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(data, snapshotV3Magic) {
		t.Fatal("Save did not emit V3 magic")
	}
	loaded := New()
	if err := loaded.LoadSnapshot(path); err != nil {
		t.Fatal(err)
	}
	got := loaded.MatchRequest("ads.example.com", "https://ads.example.com/x", "script", "", "GET")
	if !got.Block || got.Rule != "||ads.example.com^$important" {
		t.Fatalf("important rule changed after V3 round trip: %+v", got)
	}
	got = loaded.MatchRequest("cdn.example.com", "https://cdn.example.com/tracking/a.js?utm_x=1", "script", "", "GET")
	if len(got.RemoveParams) != 1 {
		t.Fatalf("sparse options changed after V3 round trip: %+v", got)
	}
}

func TestSnapshotV3RejectsCorruptChunk(t *testing.T) {
	rs := New()
	rs.AddLine("||ads.example.com^")
	rs.Finalize()
	path := filepath.Join(t.TempDir(), "rules-v3.bin")
	if err := rs.Save(path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)-1] ^= 0xff
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := New().LoadSnapshot(path); err == nil || !strings.Contains(err.Error(), "CRC") {
		t.Fatalf("corrupt snapshot error=%v", err)
	}
}

func TestSnapshotV2Compatibility(t *testing.T) {
	r, _ := parseNetRule("||legacy.example.com^")
	net, hosts, generic := compactSnapshotNet(map[string][]*NetRule{"legacy.example.com": {r}}, nil)
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(snapshot{
		Block: map[string]string{}, Allow: map[string]bool{}, Net: net, NetHost: hosts, NetGen: generic,
		Count: 1, NetCount: 1,
	}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "rules-v2.bin")
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	loaded := New()
	if err := loaded.LoadSnapshot(path); err != nil {
		t.Fatal(err)
	}
	if got, _ := loaded.MatchEx("legacy.example.com", "https://legacy.example.com/x", "script", "", "GET"); !got {
		t.Fatal("V2 snapshot rule was not loaded")
	}
}

func TestSnapshotV3DecodesMultipleNetChunks(t *testing.T) {
	net := make([]NetRule, snapshotNetChunkSize+17)
	for i := range net {
		net[i].Src = "rule"
	}
	var buf bytes.Buffer
	if err := writeRuleSnapshot(&buf, snapshot{Net: net, NetHost: map[string][]uint32{}}); err != nil {
		t.Fatal(err)
	}
	got, err := decodeRuleSnapshot(buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Net) != len(net) || got.NetTotal != len(net) {
		t.Fatalf("decoded=%d manifest=%d want=%d", len(got.Net), got.NetTotal, len(net))
	}
}
