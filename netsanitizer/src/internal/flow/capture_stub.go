//go:build !linux

package flow

import (
	"context"
	"fmt"
	"time"
)

type captureHandle struct {
	iface string
	fd    int
}

func openCapture(string) (*captureHandle, error) {
	return nil, fmt.Errorf("flow capture is only supported on linux")
}

func (h *captureHandle) close() {}

func (h *captureHandle) loop(context.Context, func(Packet), func(Packet), *uint64, *uint64, *uint64) error {
	return fmt.Errorf("flow capture is only supported on linux")
}

var _ = time.Now
