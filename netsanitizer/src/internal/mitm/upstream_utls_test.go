package mitm

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

type upstreamRTFunc func(*http.Request) (*http.Response, error)

func (f upstreamRTFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestALPNFallbackReplaysSmallPost(t *testing.T) {
	req, err := http.NewRequest(http.MethodPost, "https://login.live.com/RST2.srf", strings.NewReader("x=1"))
	if err != nil {
		t.Fatal(err)
	}
	if err := prepareUTLSReplay(req, 1<<20); err != nil {
		t.Fatal(err)
	}
	if req.GetBody == nil {
		t.Fatal("small POST did not become replayable")
	}
	var primaryCalls, fallbackCalls atomic.Int32
	primary := upstreamRTFunc(func(r *http.Request) (*http.Response, error) {
		primaryCalls.Add(1)
		return nil, errors.New(`utls: login.live.com negotiated "", want h2`)
	})
	fallback := upstreamRTFunc(func(r *http.Request) (*http.Response, error) {
		fallbackCalls.Add(1)
		b, err := io.ReadAll(r.Body)
		if err != nil || string(b) != "x=1" {
			t.Fatalf("replayed body=%q err=%v", b, err)
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: http.NoBody}, nil
	})
	tr := &alpnFallbackTransport{primary: primary, fallback: fallback}
	resp, err := tr.RoundTrip(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("resp=%v err=%v", resp, err)
	}
	if primaryCalls.Load() != 1 || fallbackCalls.Load() != 1 {
		t.Fatalf("primary=%d fallback=%d", primaryCalls.Load(), fallbackCalls.Load())
	}
}

func TestALPNFallbackCachesH1ForNonReplayablePost(t *testing.T) {
	var primaryCalls, fallbackCalls atomic.Int32
	primary := upstreamRTFunc(func(r *http.Request) (*http.Response, error) {
		primaryCalls.Add(1)
		return nil, errors.New(`utls: example.com negotiated "", want h2`)
	})
	fallback := upstreamRTFunc(func(r *http.Request) (*http.Response, error) {
		fallbackCalls.Add(1)
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: http.NoBody}, nil
	})
	tr := &alpnFallbackTransport{primary: primary, fallback: fallback}
	req, _ := http.NewRequest(http.MethodPost, "https://example.com/upload", io.NopCloser(strings.NewReader("chunked")))
	req.ContentLength = -1
	if _, err := tr.RoundTrip(req); err == nil {
		t.Fatal("first non-replayable request should return its original error")
	}
	if fallbackCalls.Load() != 0 {
		t.Fatal("non-replayable body must not be retried")
	}
	req2, _ := http.NewRequest(http.MethodPost, "https://example.com/upload", io.NopCloser(strings.NewReader("chunked")))
	req2.ContentLength = -1
	resp, err := tr.RoundTrip(req2)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("second request resp=%v err=%v", resp, err)
	}
	if primaryCalls.Load() != 1 || fallbackCalls.Load() != 1 {
		t.Fatalf("h1Only not used: primary=%d fallback=%d", primaryCalls.Load(), fallbackCalls.Load())
	}
}

func TestPrepareUTLSReplayLeavesLargeRequestStreaming(t *testing.T) {
	req, _ := http.NewRequest(http.MethodPost, "https://example.com/upload", io.NopCloser(strings.NewReader("large")))
	req.ContentLength = 5
	if err := prepareUTLSReplay(req, 4); err != nil {
		t.Fatal(err)
	}
	if req.GetBody != nil {
		t.Fatal("large request should remain streaming")
	}
}
