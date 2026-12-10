package nft

import (
	"sort"
	"strconv"
	"strings"
)

// dhcpClientIfs lists the interfaces in a zone that a DHCP client of each family runs on.
func (c *compiler) dhcpClientIfs(zone string) (v4, v6 []string) {
	in := map[string]bool{}
	for _, n := range c.zoneIfs[zone] {
		in[n] = true
	}
	for path, out := range map[string]*[]string{"/ip/dhcp-client": &v4, "/ipv6/dhcp-client": &v6} {
		for _, r := range c.c.Rows(path) {
			if n := r.Get("interface").Str(); in[n] && !c.off(path, r) {
				*out = append(*out, n)
			}
		}
	}
	sort.Strings(v4)
	sort.Strings(v6)
	return v4, v6
}

func quoted(names []string) string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = strconv.Quote(n)
	}
	return strings.Join(out, ", ")
}
