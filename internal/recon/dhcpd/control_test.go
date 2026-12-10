package dhcpd

import (
	"bufio"
	"context"
	"net"
	"path/filepath"
	"testing"
)

// fakeKea answers one command per connection, as Kea's control socket does, with a fixed reply,
// and keeps the connection open after, as Kea does.
func fakeKea(t *testing.T, reply string) string {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "k.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Skip("no unix sockets here: ", err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				bufio.NewReader(c).ReadString('\n')
				c.Write([]byte(reply[:len(reply)/2]))
				c.Write([]byte(reply[len(reply)/2:]))
			}()
		}
	}()
	return sock
}

// The reply Kea 3.0.3 gave in the lab, cut to a few statistics.
const statsReply = `{ "arguments": { "pkt4-received": [ [ 2, "2026-11-06 10:09:23.327782" ], [ 1, "2026-11-06 10:09:23.217890" ] ], ` +
	`"subnet[1].assigned-addresses": [ [ 1, "2026-11-06 10:09:23.328180" ] ], "subnet[1].total-addresses": [ [ 50, "2026-11-06 10:09:23.122023" ] ] }, "result": 0 }`

func TestStatsReadsTheLatestSample(t *testing.T) {
	sock := fakeKea(t, statsReply)
	m, err := Control{Socket: sock}.Stats(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if m["pkt4-received"] != 2 || m["subnet[1].assigned-addresses"] != 1 || m["subnet[1].total-addresses"] != 50 {
		t.Errorf("%v", m)
	}
}

func TestCallSaysWhatKeaRefused(t *testing.T) {
	sock := fakeKea(t, `{ "result": 1, "text": "unknown command 'x'" }`)
	if _, err := (Control{Socket: sock}).Call(context.Background(), "x", nil); err == nil || err.Error() != "x: unknown command 'x'" {
		t.Errorf("%v", err)
	}
}
