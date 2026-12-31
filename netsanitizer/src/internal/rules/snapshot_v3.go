package rules

import (
	"bytes"
	"encoding/binary"
	"encoding/gob"
	"fmt"
	"hash/crc32"
	"io"
	"sort"
)

var snapshotV3Magic = []byte{'N', 'S', 'R', 'U', 'L', 'E', 'V', '3', 0}

const (
	snapshotChunkManifest = 1
	snapshotChunkNet      = 2
	snapshotChunkHost     = 3
	snapshotChunkGeneric  = 4
	snapshotNetChunkSize  = 4096
	snapshotHostChunkSize = 256
	snapshotGenChunkSize  = 65536
	snapshotChunkHeader   = 9 // kind(1) + payload length(4) + CRC32(4)
)

func writeSnapshotChunk(w io.Writer, kind byte, value any) error {
	var payload bytes.Buffer
	if err := gob.NewEncoder(&payload).Encode(value); err != nil {
		return err
	}
	if payload.Len() > int(^uint32(0)) {
		return fmt.Errorf("snapshot chunk too large: %d", payload.Len())
	}
	var hdr [snapshotChunkHeader]byte
	hdr[0] = kind
	binary.BigEndian.PutUint32(hdr[1:5], uint32(payload.Len()))
	binary.BigEndian.PutUint32(hdr[5:9], crc32.ChecksumIEEE(payload.Bytes()))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(payload.Bytes())
	return err
}

// writeRuleSnapshot 写 V3 分片快照。manifest 只保存元数据与非网络规则；
// 网络规则池、host 索引和通用索引分别逐块编码，加载端无需构造完整 gob 对象图。
func writeRuleSnapshot(w io.Writer, snap snapshot) error {
	if _, err := w.Write(snapshotV3Magic); err != nil {
		return err
	}
	net, netHost, netGen := snap.Net, snap.NetHost, snap.NetGen
	snap.NetTotal = len(net)
	snap.Net = nil
	snap.NetHost = nil
	snap.NetGen = nil
	if err := writeSnapshotChunk(w, snapshotChunkManifest, snap); err != nil {
		return fmt.Errorf("snapshot manifest: %w", err)
	}
	for start := 0; start < len(net); start += snapshotNetChunkSize {
		end := min(start+snapshotNetChunkSize, len(net))
		if err := writeSnapshotChunk(w, snapshotChunkNet, net[start:end]); err != nil {
			return fmt.Errorf("snapshot net chunk %d: %w", start/snapshotNetChunkSize, err)
		}
	}
	keys := make([]string, 0, len(netHost))
	for host := range netHost {
		keys = append(keys, host)
	}
	sort.Strings(keys)
	for start := 0; start < len(keys); start += snapshotHostChunkSize {
		end := min(start+snapshotHostChunkSize, len(keys))
		part := make(map[string][]uint32, end-start)
		for _, host := range keys[start:end] {
			part[host] = netHost[host]
		}
		if err := writeSnapshotChunk(w, snapshotChunkHost, part); err != nil {
			return fmt.Errorf("snapshot host chunk %d: %w", start/snapshotHostChunkSize, err)
		}
	}
	for start := 0; start < len(netGen); start += snapshotGenChunkSize {
		end := min(start+snapshotGenChunkSize, len(netGen))
		if err := writeSnapshotChunk(w, snapshotChunkGeneric, netGen[start:end]); err != nil {
			return fmt.Errorf("snapshot generic chunk %d: %w", start/snapshotGenChunkSize, err)
		}
	}
	return nil
}

func decodeSnapshotChunk(kind byte, payload []byte, snap *snapshot, seenManifest *bool) error {
	dec := gob.NewDecoder(bytes.NewReader(payload))
	switch kind {
	case snapshotChunkManifest:
		if *seenManifest {
			return fmt.Errorf("duplicate snapshot manifest")
		}
		if err := dec.Decode(snap); err != nil {
			return err
		}
		if snap.NetTotal < 0 {
			return fmt.Errorf("invalid snapshot net total %d", snap.NetTotal)
		}
		snap.Net = make([]NetRule, 0, snap.NetTotal)
		snap.NetHost = make(map[string][]uint32)
		snap.NetGen = nil
		*seenManifest = true
	case snapshotChunkNet:
		if !*seenManifest {
			return fmt.Errorf("network chunk before manifest")
		}
		var part []NetRule
		if err := dec.Decode(&part); err != nil {
			return err
		}
		if len(snap.Net)+len(part) > snap.NetTotal {
			return fmt.Errorf("network chunks exceed manifest total %d", snap.NetTotal)
		}
		snap.Net = append(snap.Net, part...)
	case snapshotChunkHost:
		if !*seenManifest {
			return fmt.Errorf("host chunk before manifest")
		}
		var part map[string][]uint32
		if err := dec.Decode(&part); err != nil {
			return err
		}
		for host, ids := range part {
			if _, exists := snap.NetHost[host]; exists {
				return fmt.Errorf("duplicate host index %q", host)
			}
			snap.NetHost[host] = ids
		}
	case snapshotChunkGeneric:
		if !*seenManifest {
			return fmt.Errorf("generic chunk before manifest")
		}
		var part []uint32
		if err := dec.Decode(&part); err != nil {
			return err
		}
		snap.NetGen = append(snap.NetGen, part...)
	default:
		return fmt.Errorf("unknown snapshot chunk kind %d", kind)
	}
	return nil
}

func decodeRuleSnapshot(data []byte) (snapshot, error) {
	if !bytes.HasPrefix(data, snapshotV3Magic) {
		var snap snapshot
		err := gob.NewDecoder(bytes.NewReader(data)).Decode(&snap)
		return snap, err
	}
	var snap snapshot
	seenManifest := false
	for off := len(snapshotV3Magic); off < len(data); {
		if len(data)-off < snapshotChunkHeader {
			return snap, io.ErrUnexpectedEOF
		}
		kind := data[off]
		n := int(binary.BigEndian.Uint32(data[off+1 : off+5]))
		wantCRC := binary.BigEndian.Uint32(data[off+5 : off+9])
		off += snapshotChunkHeader
		if n < 0 || n > len(data)-off {
			return snap, fmt.Errorf("invalid snapshot chunk length %d", n)
		}
		payload := data[off : off+n]
		off += n
		if got := crc32.ChecksumIEEE(payload); got != wantCRC {
			return snap, fmt.Errorf("snapshot chunk kind %d CRC mismatch", kind)
		}
		if err := decodeSnapshotChunk(kind, payload, &snap, &seenManifest); err != nil {
			return snap, err
		}
	}
	if !seenManifest {
		return snap, fmt.Errorf("snapshot manifest missing")
	}
	if len(snap.Net) != snap.NetTotal {
		return snap, fmt.Errorf("snapshot network rules=%d manifest=%d", len(snap.Net), snap.NetTotal)
	}
	return snap, nil
}
