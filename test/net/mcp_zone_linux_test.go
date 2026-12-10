//go:build linux

package nettest

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

// A-5650: a token whose allowed-from names a link-local source with its interface (fe80::x/128%mgmt0, the
// form the catalogue asks for) is served from that very address, over the real stack: the real flintwalld,
// the real flintwall-web, a client in another namespace reaching the box's link-local address on the
// cable. The core is told the source zoned by interface index; the entry names the interface.
// The expected results come from the policy each token is given: which address, on which cable.
// Every refusal has its control: the good token from the same place is served in the same run.

// settledLinkLocal is the link-local address of a device in a namespace, once it has stopped being tentative.
func settledLinkLocal(t *testing.T, ns *NS, dev string) string {
	t.Helper()
	var got string
	eventually(t, 20*time.Second, dev+" has a settled link-local address", func() bool {
		out, err := ns.Try("ip", "-6", "-o", "addr", "show", "dev", dev, "scope", "link")
		if err != nil {
			return false
		}
		for _, l := range strings.Split(out, "\n") {
			if strings.Contains(l, "tentative") || strings.Contains(l, "dadfailed") {
				continue
			}
			for _, f := range strings.Fields(l) {
				if p, err := netip.ParsePrefix(f); err == nil && p.Addr().IsLinkLocalUnicast() {
					got = p.Addr().String()
					return true
				}
			}
		}
		return false
	})
	return got
}

func TestMCPLinkLocalAllowedFromByInterfaceName(t *testing.T) {
	var byName, byPrefix, otherAddr, otherCable apiToken
	var clientLL, clientLL2 string
	var boxLL, boxLL2 string
	r := newWebRig(t, func(x *Tx, r *webRig) {
		clientLL = settledLinkLocal(t, r.mgmt.ns, r.mgmt.dev)
		clientLL2 = settledLinkLocal(t, r.mgmt2.ns, r.mgmt2.dev)
		x.Add("/system/user", obj{"name": "linky", "group": "full", "password": webPW, "allowed-address": []string{"10.0.0.0/8", "2001:db8::/32", "fe80::/10"}})
		mk := func(name string, from ...string) apiToken {
			return addToken(x, obj{"name": name, "user": "linky", "scope": []string{"/:read,write"}, "permissions": []string{"commit"}, "allowed-from": from, "expires": "30d"})
		}
		// By name: the client's own address on its own cable, as the catalogue words it.
		byName = mk("byname", clientLL+"/128%"+r.mgmt.boxDev)
		// By name, a whole link-local prefix on that cable: the other cable's client has the same prefix.
		byPrefix = mk("byprefix", "fe80::/64%"+r.mgmt.boxDev)
		// Controls that must be refused from the client: another address on the right cable, and the right address on another cable.
		otherAddr = mk("otheraddr", "fe80::dead:beef/128%"+r.mgmt.boxDev)
		otherCable = mk("othercable", clientLL+"/128%"+r.mgmt2.boxDev)
		// Both clients share fe80::/64, so their refusals count against one source: the lockout is raised so the
		// controls below are refusals of the token, never of a locked source (the last check is served again).
		x.Set("/system/user/settings", "", obj{"lockout-threshold": 50})
		x.Set("/firewall/zone", r.ids["MGMT"], obj{"management": []string{"ssh", "web", "api"}})
		x.Set("/system/service/api", "", obj{"disabled": false, "force": true, "port": apiPort, "mcp": true})
	})
	b := r.b
	boxLL = settledLinkLocal(t, b.NS, r.mgmt.boxDev)
	boxLL2 = settledLinkLocal(t, b.NS, r.mgmt2.boxDev)
	eventually(t, 60*time.Second, "the API service is running", func() bool {
		return b.Status("/system/service/api", "")["state"] == "running"
	})
	// The client reaches the box's link-local address by the zone of its own device (%25 is curl's escape for %).
	url := func(h *fwHost, ll, path string) string { return "https://[" + ll + "%25" + h.dev + "]:8444" + path }
	status := func(h *fwHost, ll, tok string) string {
		c, _ := get(h, url(h, ll, "/rest/status"), "-H", "Authorization: Bearer "+tok)
		return c
	}
	mcp := func(h *fwHost, ll, tok string) string {
		c, _, _ := mcpReqURL(h, url(h, ll, "/mcp"), tok, "tools/list", nil, nil)
		return c
	}
	// The service answers the client over link-local at all: a bad token gets its 401, not silence.
	eventually(t, 40*time.Second, "the API service answers over link-local", func() bool {
		return status(r.mgmt, boxLL, "fwt_AAAAAAAAAAAAAAAA_notatoken") == "401"
	})

	// The real-box case: served on both paths, by name and by prefix.
	for name, tok := range map[string]apiToken{"by name /128": byName, "by name /64": byPrefix} {
		if c := status(r.mgmt, boxLL, tok.value); c != "200" {
			t.Errorf("%s: /rest/status from %s over link-local: %s, want 200", name, clientLL, c)
		}
		if c := mcp(r.mgmt, boxLL, tok.value); c != "200" {
			t.Errorf("%s: /mcp from %s over link-local: %s, want 200", name, clientLL, c)
		}
	}
	// Controls: the same client, tokens that must not match.
	for name, tok := range map[string]apiToken{"another address on the cable": otherAddr, "the address on another cable": otherCable} {
		if c := status(r.mgmt, boxLL, tok.value); c != "401" {
			t.Errorf("%s: /rest/status %s, want 401", name, c)
		}
		if c := mcp(r.mgmt, boxLL, tok.value); c != "401" {
			t.Errorf("%s: /mcp %s, want 401", name, c)
		}
	}
	// The other cable's client has the same fe80::/64 prefix: the /64%mgmt0 token must refuse it, by zone alone.
	if clientLL2 == clientLL {
		t.Fatalf("both clients have %s: the control proves nothing", clientLL)
	}
	if c := status(r.mgmt2, boxLL2, byPrefix.value); c != "401" {
		t.Errorf("the /64 token for %s used from the other cable: /rest/status %s, want 401", r.mgmt.boxDev, c)
	}
	if c := mcp(r.mgmt2, boxLL2, byPrefix.value); c != "401" {
		t.Errorf("the /64 token for %s used from the other cable: /mcp %s, want 401", r.mgmt.boxDev, c)
	}
	// And the first cable still serves it (the run above did it, once more after the refusals).
	if c := status(r.mgmt, boxLL, byPrefix.value); c != "200" {
		t.Errorf("control: the /64 token from its own cable after the refusal: %s, want 200", c)
	}
	// The refusals are in the audit log with their reason, and what zone form the core saw is recorded.
	entries := b.Get("/rest/audit?limit=500")["entries"]
	var seen []string
	if es, ok := entries.([]any); ok {
		for _, e := range es {
			if m, ok := e.(map[string]any); ok && m["event"] == "token.refused" {
				if s, _ := m["source-address"].(string); strings.HasPrefix(s, "fe80:") {
					seen = append(seen, s)
				}
			}
		}
	}
	if len(seen) == 0 {
		t.Errorf("no token.refused entry for a link-local source")
	}
	t.Logf("link-local sources in the audit log's refusals: %v (clients %s, %s)", seen, clientLL, clientLL2)
}
