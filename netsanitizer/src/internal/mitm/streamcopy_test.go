package mitm

import (
	"bytes"
	"io"
	"testing"
)

type recordingReader struct {
	data    []byte
	off     int
	maxRead int
}

func (r *recordingReader) Read(p []byte) (int, error) {
	if len(p) > r.maxRead {
		r.maxRead = len(p)
	}
	if r.off >= len(r.data) {
		return 0, io.EOF
	}
	n := copy(p, r.data[r.off:])
	r.off += n
	return n, nil
}

func TestCopyStreamUses64KBuffer(t *testing.T) {
	payload := bytes.Repeat([]byte("0123456789abcdef"), 4096) // 64KB
	payload = append(payload, []byte("tail")...)
	src := &recordingReader{data: payload}
	var dst bytes.Buffer

	n, err := copyStream(&dst, src)
	if err != nil {
		t.Fatalf("copyStream: %v", err)
	}
	if n != int64(len(payload)) {
		t.Fatalf("copied %d bytes, want %d", n, len(payload))
	}
	if !bytes.Equal(dst.Bytes(), payload) {
		t.Fatal("copied payload mismatch")
	}
	if src.maxRead != streamCopyBufferSize {
		t.Fatalf("max read buffer = %d, want %d", src.maxRead, streamCopyBufferSize)
	}
}
