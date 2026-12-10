package ha

import "flintwall.org/flintwall/internal/schema"

// ActiveOnlyOwner is the managed layer's owner the HA subsystem writes as: it holds each
// active-only row's disabled on the standby, which is runtime state, never a commit.
const ActiveOnlyOwner = "ha"

// ActiveOnlyKey is the field each active-only path's rows are named by.
var ActiveOnlyKey = map[string]string{
	"/interface/pppoe-client": "name", "/interface/l2tp-client": "name", "/interface/wireguard": "name",
	"/ip/dhcp-client": "interface", "/ipv6/dhcp-client": "interface", "/ip/dhcp-server": "name", "/ipv6/dhcp-server": "name",
	"/ipv6/nd": "interface", "/ip/mdns-relay": "name", "/routing/bgp/peer": "name", "/container": "name",
}

// grantActiveOnly gives the HA subsystem an overlay claim on each active-only row's disabled,
// while HA is enabled. An overlay leaves the field editable: an operator's disabled=yes still holds
// once the subsystem lets go.
func grantActiveOnly(r schema.Row, c *schema.Config) []schema.Claim {
	if r.Flag("disabled", true) {
		return nil
	}
	var out []schema.Claim
	for _, it := range r.Get("active-only").Items() {
		path, name, ok := SplitActiveOnly(it.Str())
		if !ok {
			continue
		}
		for _, row := range c.Rows(path) {
			if row.Get(ActiveOnlyKey[path]).Str() == name {
				out = append(out, schema.Claim{Owner: ActiveOnlyOwner, Path: path, ID: row.ID, Fields: []string{"disabled"},
					Overlay: true, OnRelease: schema.ReleaseClear})
			}
		}
	}
	return out
}

func init() { HA.GrantsIn = grantActiveOnly }

// ActiveOnlyNames are the names of path's rows on the active-only list, while HA is enabled. Nil
// otherwise.
func ActiveOnlyNames(c *schema.Config, path string) map[string]bool {
	rows := c.Rows(Path)
	if len(rows) == 0 || rows[0].Flag("disabled", true) {
		return nil
	}
	var out map[string]bool
	for _, it := range rows[0].Get("active-only").Items() {
		if p, name, ok := SplitActiveOnly(it.Str()); ok && p == path {
			if out == nil {
				out = map[string]bool{}
			}
			out[name] = true
		}
	}
	return out
}
