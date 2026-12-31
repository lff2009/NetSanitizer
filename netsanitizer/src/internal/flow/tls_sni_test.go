package flow

import "testing"

func buildHello(host string) []byte {
	hostLen := len(host)
	snExt := 2 + 1 + 2 + hostLen
	extTotal := 2 + 4 + snExt
	bodyLen := 2 + 32 + 1 + 2 + 2 + 1 + 1 + extTotal
	b := []byte{0x16, 0x03, 0x01, 0, 0, 0x01, 0, 0, 0}
	b[3] = byte((4 + bodyLen) >> 8)
	b[4] = byte((4 + bodyLen) & 0xff)
	b[6] = byte((bodyLen >> 16) & 0xff)
	b[7] = byte((bodyLen >> 8) & 0xff)
	b[8] = byte(bodyLen & 0xff)
	b = append(b, 0x03, 0x03)
	b = append(b, make([]byte, 32)...)
	b = append(b, 0)
	b = append(b, 0, 2, 0x13, 0x01)
	b = append(b, 1, 0)
	b = append(b, byte(extTotal>>8), byte(extTotal&0xff))
	b = append(b, 0, 0)
	b = append(b, byte(snExt>>8), byte(snExt&0xff))
	b = append(b, byte((1+2+hostLen)>>8), byte((1+2+hostLen)&0xff))
	b = append(b, 0)
	b = append(b, byte(hostLen>>8), byte(hostLen&0xff))
	b = append(b, host...)
	return b
}

func TestTLSClientHelloSNI(t *testing.T) {
	if got := tlsClientHelloSNI(buildHello("ads.example.com")); got != "ads.example.com" {
		t.Fatalf("got %q", got)
	}
	if got := tlsClientHelloSNI(buildHello("ads.example.com")[:10]); got != "" {
		t.Fatalf("truncated should be empty, got %q", got)
	}
	if got := tlsClientHelloSNI([]byte("not tls")); got != "" {
		t.Fatalf("non-tls should be empty, got %q", got)
	}
}
