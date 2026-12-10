package netattach

import (
	"fmt"
	"net"
	"strings"
	"time"
)

// The kernel's address flags (linux/if_addr.h), kept here so the wait logic builds and tests anywhere.
const (
	ifaDadFailed = 0x08
	ifaTentative = 0x40
)

// v6Addr is one IPv6 address and its kernel flags.
type v6Addr struct {
	IP    net.IP
	Flags int
}

// waitUsable polls list until no address is tentative. It fails at once on an address that failed
// duplicate address detection, and when one is still tentative after d. now and sleep are injected so
// the loop is testable.
func waitUsable(list func() ([]v6Addr, error), d time.Duration, now func() time.Time, sleep func(time.Duration)) error {
	deadline := now().Add(d)
	for {
		addrs, err := list()
		if err != nil {
			return err
		}
		var waiting []string
		for _, a := range addrs {
			switch {
			case a.Flags&ifaDadFailed != 0:
				return fmt.Errorf("%s on eth0 failed duplicate address detection: another host on the network has it", a.IP)
			case a.Flags&ifaTentative != 0:
				waiting = append(waiting, a.IP.String())
			}
		}
		if len(waiting) == 0 {
			return nil
		}
		if now().After(deadline) {
			return fmt.Errorf("%s on eth0 is still tentative after %s: duplicate address detection hasn't finished", strings.Join(waiting, ", "), d)
		}
		sleep(20 * time.Millisecond)
	}
}
