package media

import (
	"os"
	"path/filepath"
	"testing"
)

// near 生成与 h 相差指定 bit 数的哈希，用于验证索引容忍度。
func near(h string, bits int) string {
	var v uint64
	for i := 0; i < 16; i++ {
		v = v<<4 | uint64(hexVal(h[i]))
	}
	for i := 0; i < bits; i++ {
		v ^= 1 << uint(i*3%64)
	}
	out := make([]byte, 16)
	for i := 15; i >= 0; i-- {
		n := v & 0xF
		if n < 10 {
			out[i] = byte('0' + n)
		} else {
			out[i] = byte('a' + n - 10)
		}
		v >>= 4
	}
	return string(out)
}

func TestDBAddSedimentAndMatch(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fp.jsonl")
	db := NewDB(path)
	if db.Count() != 0 {
		t.Fatalf("new db count=%d", db.Count())
	}

	ads := []string{"0011223344556677", "8899aabbccddeeff", "deadbeefcafebabe", "0123456789abcdef"}
	added, err := db.Add(FingerprintEntry{Hashes: ads, Label: "ad", Source: "test"})
	if err != nil || !added {
		t.Fatalf("add: added=%v err=%v", added, err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("db file not written: %v", err)
	}
	if db.Count() != 1 {
		t.Fatalf("count=%d want 1", db.Count())
	}

	// 重复沉淀必须被识别为“已覆盖”。
	again, err := db.Add(FingerprintEntry{Hashes: ads, Source: "test"})
	if err != nil || again {
		t.Fatalf("duplicate add: added=%v err=%v", again, err)
	}

	// 少量位翻转（≤8）仍应命中，且要求至少两帧。
	probe := []string{near(ads[0], 3), near(ads[1], 5), "ffffffffffffffff"}
	hit, hits := db.MatchFrames(probe)
	if hits < 2 {
		t.Fatalf("near hashes hits=%d want >=2", hits)
	}
	if hit.Source != "test" {
		t.Fatalf("hit source=%q", hit.Source)
	}

	// 完全无关的帧不能命中。
	other := []string{"0000000000000000", "1111111111111111"}
	if _, hits := db.MatchFrames(other); hits != 0 {
		t.Fatalf("unrelated hits=%d want 0", hits)
	}

	// 重开文件时应能读回同一条目。
	db2 := NewDB(path)
	if db2.Count() != 1 {
		t.Fatalf("reload count=%d want 1", db2.Count())
	}
}

func TestDBMaxEntries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fp.jsonl")
	db := NewDB(path)
	db.SetMax(1)
	if added, err := db.Add(FingerprintEntry{Hashes: []string{"0011223344556677", "8899aabbccddeeff"}}); err != nil || !added {
		t.Fatalf("first add: %v %v", added, err)
	}
	added, err := db.Add(FingerprintEntry{Hashes: []string{"deadbeefcafebabe", "0123456789abcdef"}})
	if !isDBFull(err) || added {
		t.Fatalf("second add should hit cap: added=%v err=%v", added, err)
	}
}

func isDBFull(err error) bool {
	return err != nil && err.Error() == ErrDBFull.Error()
}

func TestChunk16(t *testing.T) {
	if got := chunk16("0123456789abcdef", 0); got != 0x0123 {
		t.Fatalf("chunk0=%04x", got)
	}
	if got := chunk16("0123456789abcdef", 3); got != 0xcdef {
		t.Fatalf("chunk3=%04x", got)
	}
	if got := chunk16("bad", 1); got != 0 {
		t.Fatalf("invalid chunk=%04x", got)
	}
}
