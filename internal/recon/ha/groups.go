package ha

import (
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
)

// JoinFunc joins the VRRP group of a family on an interface: JoinVRRPGroup, a fake in tests.
type JoinFunc func(iface string, family int) (io.Closer, int, error)

type heldGroup struct {
	c     io.Closer
	index int
}

// holdGroups keeps this box a member of the VRRP group on the parent of each instance whose adverts
// use its macvlan. keepalived joins on the macvlan, and a box that is not master keeps the macvlan
// quiet (A-3096), so its reports would never leave: a switch that follows memberships would stop
// sending it the adverts, and it would take the active role while the other box still has it. The
// parent's reports carry its own MAC. Each poll: an interface made again (a new index) is joined
// again, and a failure is said once until it changes.
func (s *Subsystem) holdGroups() {
	if s.o.JoinGroup == nil {
		return
	}
	s.mu.Lock()
	want := append([]string(nil), s.vmacGroups...)
	s.mu.Unlock()
	for key, g := range s.groups {
		iface, _, _ := strings.Cut(key, "/")
		ifi, err := net.InterfaceByName(iface)
		if !slices.Contains(want, key) || err != nil || ifi.Index != g.index {
			g.c.Close()
			delete(s.groups, key)
		}
	}
	var errs []string
	for _, key := range want {
		if _, ok := s.groups[key]; ok {
			continue
		}
		iface, fam, _ := strings.Cut(key, "/")
		c, idx, err := s.o.JoinGroup(iface, map[string]int{"4": 4, "6": 6}[fam])
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		if s.groups == nil {
			s.groups = map[string]heldGroup{}
		}
		s.groups[key] = heldGroup{c, idx}
	}
	e := strings.Join(errs, "; ")
	s.mu.Lock()
	changed := e != s.groupErr
	s.groupErr = e
	s.mu.Unlock()
	if changed {
		if e != "" {
			s.o.Log.Error("ha: the VRRP group can't be joined on the parent of a virtual-MAC interface", "err", e)
		}
	}
}

// groupKey names a parent and family in vmacGroups.
func groupKey(iface string, family int) string { return fmt.Sprintf("%s/%d", iface, family) }
