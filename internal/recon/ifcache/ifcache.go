// Package ifcache keeps the box's interface names and own addresses for a second, so a listener
// that hears a packet for each of many does not list every interface and every address for each one
// It is for a single goroutine: a listener's own loop.
package ifcache

import (
	"net"
	"net/netip"
	"time"
)

// Cache is the interfaces by index, listed at most once in a second, and the addresses of each one
// read at most once in a second as well.
type Cache struct {
	// List and Addrs are what the kernel is asked with: net.Interfaces and an interface's Addrs.
	// Unset, those are used.
	List  func() ([]net.Interface, error)
	Addrs func(net.Interface) ([]net.Addr, error)

	at    time.Time
	ifs   map[int]net.Interface
	own   map[int]map[netip.Addr]bool
	ownAt map[int]time.Time
}

func (c *Cache) refresh(now time.Time) {
	if c.ifs != nil && now.Sub(c.at) <= time.Second && !now.Before(c.at) {
		return
	}
	list := c.List
	if list == nil {
		list = net.Interfaces
	}
	c.ifs, c.at = map[int]net.Interface{}, now
	c.own, c.ownAt = map[int]map[netip.Addr]bool{}, map[int]time.Time{}
	if all, err := list(); err == nil {
		for _, i := range all {
			c.ifs[i.Index] = i
		}
	}
}

// Name is the name of the interface with this index, and whether there is one.
func (c *Cache) Name(index int, now time.Time) (string, bool) {
	c.refresh(now)
	i, ok := c.ifs[index]
	return i.Name, ok
}

// Own says whether a is one of the interface's own addresses.
func (c *Cache) Own(index int, a netip.Addr, now time.Time) bool {
	c.refresh(now)
	set, ok := c.own[index]
	if !ok {
		i, there := c.ifs[index]
		if !there {
			return false
		}
		addrs := c.Addrs
		if addrs == nil {
			addrs = func(i net.Interface) ([]net.Addr, error) { return i.Addrs() }
		}
		list, _ := addrs(i)
		set = map[netip.Addr]bool{}
		for _, x := range list {
			if n, ok := x.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(n.IP); ok {
					set[ip.Unmap()] = true
				}
			}
		}
		c.own[index] = set
	}
	return set[a.WithZone("").Unmap()]
}
