//go:build linux

package flow

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	ethPAll             = 0x0003
	ethIPv4             = 0x0800
	ethIPv6             = 0x86dd
	ethVLAN             = 0x8100
	ethQinQ             = 0x88a8
	solPacket           = 263
	packetAddMembership = 1
	packetMrPromisc     = 1
)

type captureHandle struct {
	fd    int
	iface string
	skip  map[localKey]struct{}
	nets  []*net.IPNet
}

type localKey struct {
	family byte
	ip     [16]byte
}

func htons(v uint16) uint16 {
	return (v<<8 | v>>8) & 0xffff
}

// localIPSet 收集接口自身地址，避免把路由器本机 DNS/SSH/LuCI 流量当成
// LAN 客户端流；否则 P0 数据里会混入大量 router->internet 的自身连接。
func localIPSet(ifi *net.Interface) (map[localKey]struct{}, []*net.IPNet) {
	set := map[localKey]struct{}{}
	var nets []*net.IPNet
	addrs, err := ifi.Addrs()
	if err != nil {
		return set, nets
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
			nets = append(nets, v)
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil {
			continue
		}
		if v4 := ip.To4(); v4 != nil {
			var k localKey
			k.family = 4
			copy(k.ip[:4], v4)
			set[k] = struct{}{}
			continue
		}
		if v6 := ip.To16(); v6 != nil {
			var k localKey
			k.family = 6
			copy(k.ip[:], v6)
			set[k] = struct{}{}
		}
	}
	return set, nets
}

func inNets(ip [16]byte, family byte, nets []*net.IPNet) bool {
	var n net.IP
	if family == 4 {
		n = net.IP(ip[:4])
	} else {
		n = net.IP(ip[:])
	}
	for _, cidr := range nets {
		if cidr.Contains(n) {
			return true
		}
	}
	return false
}

func isMulticast(ip [16]byte, family byte) bool {
	if family == 4 {
		return ip[0] >= 224 && ip[0] <= 239
	}
	return ip[0] == 0xff
}

func openCapture(iface string) (*captureHandle, error) {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, fmt.Errorf("interface %s: %w", iface, err)
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons(ethPAll)))
	if err != nil {
		return nil, fmt.Errorf("socket(AF_PACKET): %w", err)
	}
	cleanup := func() { _ = unix.Close(fd) }
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{
		Protocol: htons(ethPAll),
		Ifindex:  ifi.Index,
	}); err != nil {
		cleanup()
		return nil, fmt.Errorf("bind %s: %w", iface, err)
	}
	// 接收缓冲尽量放大，避免 P0 采集在突发流量下丢包；失败不致命。
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 8<<20)
	// 让 AF_PACKET 也看到非本机单播（网桥转发/其他主机流量）。
	_ = unix.SetsockoptPacketMreq(fd, solPacket, packetAddMembership, &unix.PacketMreq{
		Ifindex: int32(ifi.Index),
		Type:    packetMrPromisc,
	})
	if err := unix.SetNonblock(fd, true); err != nil {
		cleanup()
		return nil, fmt.Errorf("setnonblock: %w", err)
	}
	skip, nets := localIPSet(ifi)
	return &captureHandle{fd: fd, iface: iface, skip: skip, nets: nets}, nil
}

func (h *captureHandle) close() {
	if h != nil && h.fd >= 0 {
		_ = unix.Close(h.fd)
		h.fd = -1
	}
}

func (h *captureHandle) loop(ctx context.Context, out func(Packet), onUDP443 func(Packet), packets, bytes, parseErrors *uint64) error {
	buf := make([]byte, 64*1024)
	// 用一个复用的 pollfd 等数据，替代「EAGAIN 就 2ms 定时器空转」：
	// 空转会每次分配一个 time.Timer，突发流量下 TPS 越高分配越密；
	// poll 让内核直接阻塞到有包或超时，CPU 和分配都降下来。
	pfds := []unix.PollFd{{Fd: int32(h.fd), Events: unix.POLLIN}}
	for {
		n, _, err := unix.Recvfrom(h.fd, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) {
				if _, perr := unix.Poll(pfds, 200); perr != nil && !errors.Is(perr, unix.EINTR) {
					select {
					case <-ctx.Done():
						return nil
					default:
					}
					return perr
				}
				select {
				case <-ctx.Done():
					return nil
				default:
					continue
				}
			}
			select {
			case <-ctx.Done():
				return nil
			default:
			}
			return err
		}
		atomic.AddUint64(packets, 1)
		p, ok := parseFrame(buf[:n], h.iface, time.Now())
		if !ok {
			atomic.AddUint64(parseErrors, 1)
			continue
		}
		if _, local := h.skip[localKey{family: p.Family, ip: p.SrcIP}]; local {
			continue
		}
		if _, local := h.skip[localKey{family: p.Family, ip: p.DstIP}]; local {
			continue
		}
		// 只保留至少一端在 br-lan 网段内的流，避免把纯上游/旁路流量也计入。
		srcLAN := inNets(p.SrcIP, p.Family, h.nets)
		dstLAN := inNets(p.DstIP, p.Family, h.nets)
		if !srcLAN && !dstLAN {
			continue
		}
		// 只看 LAN 和外部之间的流；LAN 内组播（SSDP/mDNS）和 LAN-to-LAN
		// 与广告过滤无关，留着会稀释对比结果。
		if srcLAN && dstLAN {
			continue
		}
		if isMulticast(p.DstIP, p.Family) {
			continue
		}
		p.SrcLAN = srcLAN
		p.DstLAN = dstLAN
		atomic.AddUint64(bytes, uint64(p.Length))
		if onUDP443 != nil && p.Proto == 17 && len(p.Payload) > 0 && (p.SrcPort == 443 || p.DstPort == 443) {
			onUDP443(p)
		}
		out(p)
	}
}

func parseFrame(frame []byte, iface string, now time.Time) (Packet, bool) {
	off := 14
	if len(frame) < off {
		return Packet{}, false
	}
	typ := binary.BigEndian.Uint16(frame[12:14])
	for typ == ethVLAN || typ == ethQinQ {
		if len(frame) < off+4 {
			return Packet{}, false
		}
		typ = binary.BigEndian.Uint16(frame[off+2 : off+4])
		off += 4
	}
	switch typ {
	case ethIPv4:
		return parseIPv4(frame, off, iface, now)
	case ethIPv6:
		return parseIPv6(frame, off, iface, now)
	default:
		return Packet{}, false
	}
}

func parseIPv4(frame []byte, off int, iface string, now time.Time) (Packet, bool) {
	if len(frame) < off+20 {
		return Packet{}, false
	}
	ihl := int(frame[off]&0x0f) * 4
	if ihl < 20 || len(frame) < off+ihl {
		return Packet{}, false
	}
	total := int(binary.BigEndian.Uint16(frame[off+2 : off+4]))
	if total < ihl || off+total > len(frame) {
		// 抓包可能被截断；尽量使用实际可用长度，避免丢掉整条流。
		total = len(frame) - off
	}
	proto := frame[off+9]
	p := Packet{
		Time:   now,
		Iface:  iface,
		Family: 4,
		Proto:  proto,
		Length: uint32(total),
	}
	copy(p.SrcIP[:4], frame[off+12:off+16])
	copy(p.DstIP[:4], frame[off+16:off+20])
	l4 := off + ihl
	switch proto {
	case 6:
		if len(frame) < l4+20 {
			return Packet{}, false
		}
		p.SrcPort = binary.BigEndian.Uint16(frame[l4 : l4+2])
		p.DstPort = binary.BigEndian.Uint16(frame[l4+2 : l4+4])
		p.TCPFlags = frame[l4+13]
		if p.SrcPort == 443 || p.DstPort == 443 {
			doff := int(frame[l4+12]>>4) * 4
			if doff >= 20 {
				end := off + total
				if end > len(frame) {
					end = len(frame)
				}
				if end > l4+doff {
					p.SNI = tlsClientHelloSNI(frame[l4+doff : end])
				}
			}
		}
	case 17:
		if len(frame) < l4+8 {
			return Packet{}, false
		}
		p.SrcPort = binary.BigEndian.Uint16(frame[l4 : l4+2])
		p.DstPort = binary.BigEndian.Uint16(frame[l4+2 : l4+4])
		if p.SrcPort == 443 || p.DstPort == 443 {
			end := off + total
			if end > len(frame) {
				end = len(frame)
			}
			if end > l4+8 {
				p.Payload = frame[l4+8 : end]
			}
		}
	default:
		return Packet{}, false
	}
	return p, true
}

func parseIPv6(frame []byte, off int, iface string, now time.Time) (Packet, bool) {
	if len(frame) < off+40 {
		return Packet{}, false
	}
	payload := int(binary.BigEndian.Uint16(frame[off+4 : off+6]))
	length := 40 + payload
	if off+length > len(frame) {
		length = len(frame) - off
	}
	next := frame[off+6]
	l4 := off + 40
	for {
		switch next {
		case 0, 43, 60: // hop-by-hop / routing / destination options
			if len(frame) < l4+8 {
				return Packet{}, false
			}
			next = frame[l4]
			l4 += (int(frame[l4+1]) + 1) * 8
		case 44: // fragment：P0 不重组，直接跳过
			return Packet{}, false
		default:
			goto done
		}
	}
done:
	p := Packet{
		Time:   now,
		Iface:  iface,
		Family: 6,
		Proto:  next,
		Length: uint32(length),
	}
	copy(p.SrcIP[:], frame[off+8:off+24])
	copy(p.DstIP[:], frame[off+24:off+40])
	switch next {
	case 6:
		if len(frame) < l4+20 {
			return Packet{}, false
		}
		p.SrcPort = binary.BigEndian.Uint16(frame[l4 : l4+2])
		p.DstPort = binary.BigEndian.Uint16(frame[l4+2 : l4+4])
		p.TCPFlags = frame[l4+13]
		if p.SrcPort == 443 || p.DstPort == 443 {
			doff := int(frame[l4+12]>>4) * 4
			if doff >= 20 {
				end := off + length
				if end > len(frame) {
					end = len(frame)
				}
				if end > l4+doff {
					p.SNI = tlsClientHelloSNI(frame[l4+doff : end])
				}
			}
		}
	case 17:
		if len(frame) < l4+8 {
			return Packet{}, false
		}
		p.SrcPort = binary.BigEndian.Uint16(frame[l4 : l4+2])
		p.DstPort = binary.BigEndian.Uint16(frame[l4+2 : l4+4])
		if p.SrcPort == 443 || p.DstPort == 443 {
			end := off + length
			if end > len(frame) {
				end = len(frame)
			}
			if end > l4+8 {
				p.Payload = frame[l4+8 : end]
			}
		}
	default:
		return Packet{}, false
	}
	return p, true
}

var _ = syscall.AF_PACKET // 保持 syscall 依赖在旧内核构建时可见
