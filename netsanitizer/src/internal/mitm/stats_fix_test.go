package mitm

import (
	"context"
	"errors"
	"io"
	"testing"
)

func TestClientAbortClassification(t *testing.T) {
	cases := []struct {
		err  error
		want bool
	}{
		{context.Canceled, true},
		{context.DeadlineExceeded, true},
		{io.EOF, true},
		{io.ErrUnexpectedEOF, true},
		{errors.New("read tcp: connection reset by peer"), true},
		{errors.New("write tcp: broken pipe"), true},
		{errors.New("tls: handshake failure"), false},
		{errors.New("upstream: 502 bad gateway"), false},
	}
	for _, c := range cases {
		if got := isClientAbort(c.err); got != c.want {
			t.Errorf("isClientAbort(%v)=%v, want %v", c.err, got, c.want)
		}
	}
}

func TestPinOrMTLSClassification(t *testing.T) {
	cases := []struct {
		err  error
		want bool
	}{
		{errors.New("remote error: tls: bad certificate"), true},
		{errors.New("tls: certificate required"), true},
		{errors.New("x509: certificate signed by unknown authority"), true},
		{errors.New("x509: failed to verify certificate"), true},
		{errors.New("tls: handshake failure"), false},
		{io.EOF, false},
	}
	for _, c := range cases {
		if got := isPinOrMTLSError(c.err); got != c.want {
			t.Errorf("isPinOrMTLSError(%v)=%v, want %v", c.err, got, c.want)
		}
	}
}
