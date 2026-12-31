package flow

import (
	"context"
	"fmt"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/quicsni"
)

type Observer struct {
	cfg     Config
	log     *log.Logger
	table   *Table
	writer  *Writer
	sniffer *quicsni.Sniffer
	started time.Time

	packets     uint64
	bytes       uint64
	parseErrors uint64
	closedFlows uint64
	snapshots   uint64
}

func NewObserver(cfg Config, logger *log.Logger) (*Observer, error) {
	if logger == nil {
		logger = log.Default()
	}
	w, err := NewWriter(cfg.OutDir)
	if err != nil {
		return nil, err
	}
	o := &Observer{
		cfg:     cfg,
		log:     logger,
		table:   NewTable(cfg),
		writer:  w,
		started: time.Now(),
	}
	if cfg.QUICSniff {
		o.sniffer, err = quicsni.New(cfg.OutDir, logger)
		if err != nil {
			return nil, err
		}
	}
	return o, nil
}

func (o *Observer) Run(ctx context.Context) error {
	ifaces := strings.Split(o.cfg.Iface, ",")
	var handles []*captureHandle
	cleanup := func() {
		for _, h := range handles {
			h.close()
		}
	}
	defer cleanup()

	for _, raw := range ifaces {
		iface := strings.TrimSpace(raw)
		if iface == "" {
			continue
		}
		h, err := openCapture(iface)
		if err != nil {
			return err
		}
		handles = append(handles, h)
		o.log.Printf("capture iface=%s fd=%d", iface, h.fd)
	}

	var wg sync.WaitGroup
	for _, h := range handles {
		h := h
		wg.Add(1)
		go func() {
			defer wg.Done()
			onUDP443 := func(p Packet) {
				if o.sniffer != nil && len(p.Payload) > 0 {
					o.sniffer.Observe(p.SrcIP, p.DstIP, p.Family, p.SrcPort, p.DstPort, p.SrcLAN, p.DstLAN, p.Payload, p.Time)
				}
			}
			if err := h.loop(ctx, o.table.Add, onUDP443, &o.packets, &o.bytes, &o.parseErrors); err != nil {
				o.log.Printf("capture %s stopped: %v", h.iface, err)
			}
		}()
	}

	interval := o.cfg.Interval
	if interval <= 0 {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			cleanup()
			wg.Wait()
			return nil
		case now := <-ticker.C:
			closed := o.table.Expire(now)
			if err := o.writer.AppendClosed(closed); err != nil {
				o.log.Printf("write closed: %v", err)
			}
			atomic.AddUint64(&o.closedFlows, uint64(len(closed)))
			if o.sniffer != nil {
				if err := o.sniffer.Flush(now); err != nil {
					o.log.Printf("flush quic-sni: %v", err)
				}
			}
			total, recs, at := o.table.Snapshot(o.cfg.MaxOutput)
			atomic.AddUint64(&o.snapshots, 1)
			st := Status{
				StartedAt:    o.started,
				UpdatedAt:    at,
				Iface:        strings.Join(ifaces, ","),
				UptimeSec:    int64(at.Sub(o.started).Seconds()),
				Packets:      atomic.LoadUint64(&o.packets),
				Bytes:        atomic.LoadUint64(&o.bytes),
				ParseErrors:  atomic.LoadUint64(&o.parseErrors),
				ActiveFlows:  total,
				ClosedFlows:  atomic.LoadUint64(&o.closedFlows),
				Snapshots:    atomic.LoadUint64(&o.snapshots),
				LastSnapshot: at,
			}
			if o.sniffer != nil {
				qs := o.sniffer.Status()
				st.QUICSNI = &qs
			}
			snap := Snapshot{
				GeneratedAt: at,
				TotalFlows:  total,
				Shown:       len(recs),
				Flows:       recs,
			}
			if err := o.writer.WriteSnapshot(snap, st); err != nil {
				o.log.Printf("write snapshot: %v", err)
			}
			o.log.Printf("snapshot flows=%d shown=%d packets=%d", total, len(recs), st.Packets)
		}
	}
}

func (o *Observer) Summary() string {
	return fmt.Sprintf("iface=%s active=%d packets=%d", o.cfg.Iface, o.table.Active(), atomic.LoadUint64(&o.packets))
}
