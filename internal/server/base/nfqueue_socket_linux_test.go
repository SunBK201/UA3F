//go:build linux

package base

import (
	"encoding/binary"
	"errors"
	"os"
	"testing"
	"time"

	nfq "github.com/florianl/go-nfqueue/v2"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func TestQueueSocketReceive(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fds[0]) }()
	reader := os.NewFile(uintptr(fds[1]), "queue")
	defer func() { _ = reader.Close() }()
	raw, err := reader.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	sock := &queueSocket{raw: raw, buf: make([]byte, 64)}
	write := func(b []byte) {
		t.Helper()
		if _, err := unix.Write(fds[0], b); err != nil {
			t.Fatal(err)
		}
	}

	// The last message can end immediately after its payload, without padding.
	b := make([]byte, unix.NLMSG_HDRLEN+3)
	binary.NativeEndian.PutUint32(b, uint32(len(b)))
	binary.NativeEndian.PutUint16(b[6:], unix.NLM_F_MULTI)
	copy(b[unix.NLMSG_HDRLEN:], "one")
	write(b)
	first, err := sock.Receive()
	if err != nil || len(first) != 1 {
		t.Fatalf("first receive: %v, %v", first, err)
	}
	binary.NativeEndian.PutUint16(b[6:], 0)
	copy(b[unix.NLMSG_HDRLEN:], "two")
	write(b)
	second, err := sock.Receive()
	if err != nil || len(second) != 1 {
		t.Fatalf("second receive: %v, %v", second, err)
	}
	if string(first[0].Data) != "one" || string(second[0].Data) != "two" {
		t.Fatalf("multipart data changed after buffer reuse: %q, %q", first[0].Data, second[0].Data)
	}

	write(make([]byte, len(sock.buf)+1))
	if _, err := sock.Receive(); !errors.Is(err, unix.EMSGSIZE) {
		t.Fatalf("truncated datagram: got %v, want EMSGSIZE", err)
	}
}

func TestQueueSocketExecute(t *testing.T) {
	// A read-only link query exercises both the scatter/gather send and the
	// kernel's sequence and port ID checks without needing NFQUEUE privileges.
	conn, err := netlink.Dial(unix.NETLINK_ROUTE, nil)
	if err != nil {
		t.Fatal(err)
	}
	queue := &nfq.Nfqueue{Con: conn}
	defer func() { _ = queue.Close() }()
	if err := configureQueueSocket(queue); err != nil {
		t.Fatal(err)
	}
	if err := queue.Con.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	request := netlink.Message{
		Header: netlink.Header{Type: unix.RTM_GETLINK, Flags: netlink.Request | netlink.Dump},
		Data:   make([]byte, unix.SizeofIfInfomsg),
	}
	messages, err := queue.Con.Execute(request)
	if err != nil {
		t.Fatal(err)
	}
	if len(messages) == 0 || messages[0].Header.Type != unix.RTM_NEWLINK || len(messages[0].Data) < unix.SizeofIfInfomsg {
		t.Fatalf("unexpected link dump: %v", messages)
	}
	if messages[0].Header.PID == 0 || messages[0].Header.Sequence == 0 {
		t.Fatalf("missing netlink reply identifiers: %+v", messages[0].Header)
	}
}
