//go:build linux

package base

import (
	"encoding/binary"
	"fmt"
	"io"
	"syscall"

	nfq "github.com/florianl/go-nfqueue/v2"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// queueSocket bypasses netlink's per-message size probe and socket's
// cancellation goroutines. RawConn still handles polling and deadlines.
type queueSocket struct {
	*netlink.Conn
	raw syscall.RawConn
	buf []byte
}

// Wrap the existing socket before registration. The embedded connection owns
// the descriptor and forwards deadlines, buffer settings and Close.
func configureQueueSocket(nf *nfq.Nfqueue) error {
	raw, err := nf.Con.SyscallConn()
	if err != nil {
		return err
	}
	var addr unix.Sockaddr
	var socketErr error
	if err := raw.Control(func(fd uintptr) {
		addr, socketErr = unix.Getsockname(int(fd))
	}); err != nil {
		return err
	}
	if socketErr != nil {
		return socketErr
	}
	local, ok := addr.(*unix.SockaddrNetlink)
	if !ok {
		return fmt.Errorf("unexpected socket address %T", addr)
	}
	// Allow room for a full IP packet and the NFQUEUE/conntrack metadata.
	sock := &queueSocket{Conn: nf.Con, raw: raw, buf: make([]byte, 128<<10)}
	nf.Con = netlink.NewConn(sock, local.Pid)
	return nil
}

// go-nfqueue has one reader and copies payload and conntrack attributes before
// calling the worker dispatcher. Only multipart replies can span reads.
func (s *queueSocket) Receive() ([]netlink.Message, error) {
	var n, flags int
	var recvErr error
	err := s.raw.Read(func(fd uintptr) bool {
		for {
			n, _, flags, _, recvErr = unix.Recvmsg(int(fd), s.buf, nil, 0)
			if recvErr != unix.EINTR {
				return recvErr != unix.EAGAIN
			}
		}
	})
	if err != nil {
		return nil, err
	}
	if recvErr != nil {
		return nil, recvErr
	}
	if flags&unix.MSG_TRUNC != 0 {
		return nil, unix.EMSGSIZE
	}
	if n < unix.NLMSG_HDRLEN {
		return nil, io.ErrUnexpectedEOF
	}

	// ParseNetlinkMessage expects a padded final message. The kernel may
	// omit up to three bytes of trailing padding.
	aligned := (n + unix.NLMSG_ALIGNTO - 1) &^ (unix.NLMSG_ALIGNTO - 1)
	clear(s.buf[n:aligned])
	raw, err := syscall.ParseNetlinkMessage(s.buf[:aligned])
	if err != nil {
		return nil, err
	}
	// netlink may retain the whole batch while waiting for NLMSG_DONE.
	messages := make([]netlink.Message, len(raw))
	for i, msg := range raw {
		header := msg.Header
		if len(raw) > 1 || header.Flags&unix.NLM_F_MULTI != 0 {
			msg.Data = append([]byte(nil), msg.Data...)
		}
		messages[i] = netlink.Message{
			Header: netlink.Header{
				Length:   header.Len,
				Type:     netlink.HeaderType(header.Type),
				Flags:    netlink.HeaderFlags(header.Flags),
				Sequence: header.Seq,
				PID:      header.Pid,
			},
			Data: msg.Data,
		}
	}
	return messages, nil
}

// Send the netlink header and the existing verdict payload in one datagram.
// All NFQUEUE messages are already padded by the attribute encoder.
func (s *queueSocket) Send(msg netlink.Message) error {
	if int(msg.Header.Length) != unix.NLMSG_HDRLEN+len(msg.Data) {
		_, err := s.Conn.Send(msg)
		return err
	}
	var header [unix.NLMSG_HDRLEN]byte
	binary.NativeEndian.PutUint32(header[0:4], msg.Header.Length)
	binary.NativeEndian.PutUint16(header[4:6], uint16(msg.Header.Type))
	binary.NativeEndian.PutUint16(header[6:8], uint16(msg.Header.Flags))
	binary.NativeEndian.PutUint32(header[8:12], msg.Header.Sequence)
	binary.NativeEndian.PutUint32(header[12:16], msg.Header.PID)
	parts := [][]byte{header[:], msg.Data}
	dst := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
	var n int
	var sendErr error
	err := s.raw.Write(func(fd uintptr) bool {
		for {
			n, sendErr = unix.SendmsgBuffers(int(fd), parts, nil, dst, 0)
			if sendErr != unix.EINTR {
				return sendErr != unix.EAGAIN
			}
		}
	})
	if err != nil {
		return err
	}
	if sendErr != nil {
		return sendErr
	}
	if n != int(msg.Header.Length) {
		return io.ErrShortWrite
	}
	return nil
}

func (s *queueSocket) SendMessages(messages []netlink.Message) error {
	_, err := s.Conn.SendMessages(messages)
	return err
}
