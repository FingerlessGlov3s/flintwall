//go:build linux

package nettest

import (
	"strings"
	"testing"
)

// T-SET-1 for a peer's client settings, which do nothing on the box: they only go into what
// show-client-config prints. So they're read back by using what it prints. A plain WireGuard end
// that has never heard of Flintwall takes the config, with only its own private key put in, and
// reaches the box through the tunnel on both families. Before it has the config, it can't, which is
// the control.
func TestWireGuardClientConfig(t *testing.T) {
	b := newBox(t, "fw")
	far := newNS(t, "far")
	veth(t, b.NS, "wgu1", far, "wgu2")
	far.IP("addr", "add", "198.51.100.2/24", "dev", "wgu2")
	b.Start()
	priv, pub := genKey(t)
	x := b.Begin()
	x.Add("/ip/address", obj{"address": "198.51.100.1/24", "interface": "wgu1"})
	tun := x.Add("/interface/wireguard", obj{"name": "twc", "listen-port": 51900})
	x.Add("/ip/address", obj{"address": "192.0.2.1/24", "interface": "twc"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:77::1/64", "interface": "twc", "no-dad": true})
	peer := x.Add("/interface/wireguard/peer", obj{"interface": tun, "public-key": pub,
		"allowed-address": []string{"192.0.2.2/32", "2001:db8:77::2/128"},
		"client-address":  []string{"192.0.2.2/32", "2001:db8:77::2/128"}, "client-dns": []string{"192.0.2.1"},
		"client-endpoint": "198.51.100.1:51900", "client-keepalive": 5, "client-listen-port": 51901,
		"client-allowed-address": []string{"192.0.2.0/24", "2001:db8:77::/64"}})
	x.Commit()
	out := b.Action("/rest/interface/wireguard/peer/"+peer+"/action/show-client-config", obj{})
	conf, _ := out["config"].(string)
	t.Logf("show-client-config:\n%s", conf)
	boxPub := strings.TrimSpace(b.NS.Run("wg", "show", "twc", "public-key"))
	for _, want := range []string{"Address = 192.0.2.2/32, 2001:db8:77::2/128", "DNS = 192.0.2.1", "ListenPort = 51901",
		"PublicKey = " + boxPub, "Endpoint = 198.51.100.1:51900", "AllowedIPs = 192.0.2.0/24, 2001:db8:77::/64", "PersistentKeepalive = 5"} {
		if !strings.Contains(conf, want+"\n") {
			t.Errorf("the config should have %q", want)
		}
	}
	if strings.Contains(conf, "PresharedKey") || strings.Contains(conf, priv) {
		t.Error("the config should have no preshared key, and Flintwall never has the far end's private key")
	}
	far.IP("link", "add", "wg0", "type", "wireguard")
	far.IP("addr", "add", "192.0.2.2/24", "dev", "wg0")
	far.IP("addr", "add", "2001:db8:77::2/64", "dev", "wg0", "nodad")
	far.IP("link", "set", "wg0", "up")
	for _, a := range []string{"192.0.2.1", "2001:db8:77::1"} {
		if far.Ping(a) {
			t.Fatalf("the control: with no config, the far end shouldn't reach %s", a)
		}
	}
	// wg takes what wg-quick adds, Address and DNS, out, as the far end's own tools would.
	var keep []string
	for _, l := range strings.Split(conf, "\n") {
		switch {
		case strings.HasPrefix(l, "Address"), strings.HasPrefix(l, "DNS"):
		case strings.HasPrefix(l, "PrivateKey"):
			keep = append(keep, "PrivateKey = "+priv)
		default:
			keep = append(keep, l)
		}
	}
	far.Run("wg", "setconf", "wg0", writeTemp(t, strings.Join(keep, "\n")))
	if got := strings.TrimSpace(far.Run("wg", "show", "wg0", "listen-port")); got != "51901" {
		t.Errorf("client-listen-port: the far end listens on %s", got)
	}
	if got := strings.TrimSpace(far.Run("wg", "show", "wg0", "persistent-keepalive")); !strings.HasSuffix(got, "\t5") {
		t.Errorf("client-keepalive: the far end has %q", got)
	}
	for _, a := range []string{"192.0.2.1", "2001:db8:77::1"} {
		if !far.Ping(a) {
			t.Errorf("with the config it was given, the far end can't reach %s", a)
		}
	}
}
