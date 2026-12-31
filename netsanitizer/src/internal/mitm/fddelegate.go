package mitm

import (
	"fmt"
	"log"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

// ListenAndServeFDDelegate 接收 Rust 主边缘通过 SCM_RIGHTS 递过来的已连接
// socket。fd 本身保留 TPROXY 的原始 LocalAddr/RemoteAddr，因此 Go 侧仍能
// 拿到原始目的 IP、端口和客户端 IP，再走完整的 MITM/策略/ECH/证书固定学习。
//
// 每个控制连接只传一个 fd：Rust 连一次、sendmsg 一次、关闭；Go accept 后
// 收 fd，转成 net.Conn，再交给正常 handle 路径。
func (s *Server) ListenAndServeFDDelegate(path string, logger *log.Logger) error {
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return fmt.Errorf("fd delegate listen %s: %w", path, err)
	}
	defer ln.Close()
	_ = os.Chmod(path, 0600)
	if logger != nil {
		logger.Printf("go fd delegate socket: %s", path)
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			return fmt.Errorf("fd delegate accept: %w", err)
		}
		go s.acceptFDDelegate(c, logger)
	}
}

func (s *Server) acceptFDDelegate(c net.Conn, logger *log.Logger) {
	defer c.Close()
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return
	}
	buf := make([]byte, 1)
	oob := make([]byte, unix.CmsgSpace(4))
	n, oobn, _, _, err := uc.ReadMsgUnix(buf, oob)
	if err != nil || n == 0 || oobn == 0 {
		if logger != nil && err != nil {
			logger.Printf("fd delegate readmsg: %v", err)
		}
		return
	}
	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil || len(msgs) == 0 {
		if logger != nil {
			logger.Printf("fd delegate cmsg: %v", err)
		}
		return
	}
	fds, err := unix.ParseUnixRights(&msgs[0])
	if err != nil || len(fds) == 0 {
		if logger != nil {
			logger.Printf("fd delegate rights: %v", err)
		}
		return
	}
	f := os.NewFile(uintptr(fds[0]), "netsanitizer-fd-delegated")
	if f == nil {
		return
	}
	conn, err := net.FileConn(f)
	_ = f.Close()
	if err != nil {
		if logger != nil {
			logger.Printf("fd delegate fileconn: %v", err)
		}
		return
	}
	// 被委托的连接需要强制尝试解密：Rust 已经判定自己解不了，Go 的 smart
	// 若再按“未命中规则”直通，就失去委托意义。显式 passthrough/内置兼容
	// 列表仍然优先，交给 Go 自己的 ECH/证书固定学习处理。
	s.handleDelegated(conn)
}
