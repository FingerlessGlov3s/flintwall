//go:build linux

package listeners

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// request is a struct inet_diag_req_v2 asking for one protocol and family.
func request(proto uint8, family uint8, states uint32) []byte {
	b := make([]byte, 56)
	b[0], b[1] = family, proto
	// The kernel adds INET_DIAG_SKV6ONLY by itself to a listening or unconnected IPv6 socket, with
	// the traffic-class extension on as ss asks for it.
	b[2] = 1 << (6 - 1) // INET_DIAG_TCLASS
	binary.LittleEndian.PutUint32(b[4:8], states)
	return b
}

// Read lists every listening socket in the core's network namespace, sorted. A socket's process is
// found from its inode; a socket no process holds has none.
func Read() ([]Socket, error) {
	c, err := netlink.Dial(unix.NETLINK_SOCK_DIAG, nil)
	if err != nil {
		return nil, fmt.Errorf("sock_diag: %w", err)
	}
	defer c.Close()
	var out []Socket
	for _, p := range []struct {
		name   string
		proto  uint8
		states uint32
	}{{"tcp", unix.IPPROTO_TCP, 1 << tcpListen}, {"udp", unix.IPPROTO_UDP, 1 << tcpClose}} {
		for _, fam := range []uint8{unix.AF_INET, unix.AF_INET6} {
			msgs, err := c.Execute(netlink.Message{
				Header: netlink.Header{Type: sockDiagByFamily, Flags: netlink.Request | netlink.Dump},
				Data:   request(p.proto, fam, p.states),
			})
			if err != nil {
				return nil, fmt.Errorf("sock_diag %s family %d: %w", p.name, fam, err)
			}
			for _, m := range msgs {
				if s, ok := ParseDiag(p.name, m.Data); ok {
					out = append(out, s)
				}
			}
		}
	}
	owners := owners("/proc")
	for i := range out {
		if o, ok := owners[out[i].Inode]; ok {
			out[i].PID, out[i].Process = o.pid, o.name
		}
	}
	Sort(out)
	return out, nil
}

type owner struct {
	pid  int
	name string
}

// owners maps a socket's inode to a process holding it, from each process's open files.
func owners(proc string) map[uint32]owner {
	out := map[uint32]owner{}
	dirs, _ := filepath.Glob(filepath.Join(proc, "[0-9]*"))
	for _, d := range dirs {
		pid, err := strconv.Atoi(filepath.Base(d))
		if err != nil {
			continue
		}
		fds, err := os.ReadDir(filepath.Join(d, "fd"))
		if err != nil {
			continue
		}
		name := ""
		for _, fd := range fds {
			l, err := os.Readlink(filepath.Join(d, "fd", fd.Name()))
			if err != nil || !strings.HasPrefix(l, "socket:[") {
				continue
			}
			n, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(l, "socket:["), "]"), 10, 32)
			if err != nil {
				continue
			}
			if _, ok := out[uint32(n)]; ok {
				continue
			}
			if name == "" {
				b, _ := os.ReadFile(filepath.Join(d, "comm"))
				name = strings.TrimSpace(string(b))
			}
			out[uint32(n)] = owner{pid, name}
		}
	}
	return out
}
