package mdns

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

var iot6 = netip.MustParseAddrPort("[2001:db8:2::20]:5353")

// A goodbye for an instance that names another target than the one stored gives up the
// stored host, and does not take a host another instance still uses. Run for both families.
func TestGoodbyeWithAnotherTargetGivesUpTheStoredHost(t *testing.T) {
	for _, fam := range []int{4, 6} {
		t.Run(fmt.Sprintf("v%d", fam), func(t *testing.T) {
			now := time.Unix(1_800_000_000, 0)
			c := newTestCore(castRule())
			src := iot4
			if fam == 6 {
				src = iot6
			}
			send := func(m *Msg) {
				now = now.Add(time.Second)
				settle(c, now, m, "lan")
				c.Handle(now, Packet{TTL: 255, Fam: fam, If: "iot", Src: src, Data: pack(t, m)})
			}
			s := c.rules[0]
			send(srvMsg("Hall TV", "hostA", 4500))
			if len(s.hosts) != 1 {
				t.Fatalf("setup: %d hosts", len(s.hosts))
			}
			send(srvMsg("Hall TV", "hostB", 0))
			if len(s.hosts) != 0 || len(s.seen) != 0 || len(s.hostRefs) != 0 {
				t.Errorf("after the goodbye: hosts %d seen %d refs %d, want none", len(s.hosts), len(s.seen), len(s.hostRefs))
			}
			// The flood: pairs of a long announcement and a goodbye naming another target.
			for i := 0; i < 500; i++ {
				send(srvMsg("Hall TV", fmt.Sprintf("h%d", i), 4_000_000_000))
				send(srvMsg("Hall TV", "z", 0))
			}
			if len(s.hosts) != 0 {
				t.Errorf("%d hosts left by the flood", len(s.hosts))
			}
			// The control: a goodbye naming the same host while another instance uses it keeps the host.
			send(srvMsg("Hall TV", "shared", 4500))
			send(srvMsg("Den TV", "shared", 4500))
			send(srvMsg("Hall TV", "shared", 0))
			if _, ok := s.hosts[n("shared.local").Key()]; !ok || len(s.seen) != 1 {
				t.Errorf("the host another instance uses was dropped: hosts %d seen %d", len(s.hosts), len(s.seen))
			}
			send(srvMsg("Den TV", "shared", 0))
			if len(s.hosts) != 0 {
				t.Errorf("the last user's goodbye left %d hosts", len(s.hosts))
			}
		})
	}
}
