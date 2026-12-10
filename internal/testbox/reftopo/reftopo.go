// Package reftopo is the reference topology (docs/spec/12-testing.md, T-CLI-7 and M8's exit) as the CLI lines
// an operator would type. One source for every test that builds it: the CLI's on a fresh box (test/e2e), and
// the web interface's, which drives the same lines through its forms and windows (ui/e2e/topology.mjs,
// internal/web/uitopo_test.go). Documentation addresses only.
package reftopo

import "strings"

// Zone is one zone on one interface, with the colour the web interface shows it in (display only: a colour
// changes nothing in the firewall).
type Zone struct {
	Zone, Dev, V4, V6, Colour string
}

// Zones are the topology's zones, with addresses of both families in more than one spelling.
var Zones = []Zone{
	{"TRUST", "e-trust", "192.0.2.1/28", "2001:db8:10::1/64", "green"},
	{"MGMT", "e-mgmt", "192.0.2.17/28", "2001:DB8:11:0::1/64", "purple"},
	{"SERVERS", "bond0", "192.0.2.33/28", "2001:db8:12::1/64", "blue"},
	{"PRINTERS", "e-printers", "192.0.2.49/28", "2001:0db8:0013::1/64", "teal"},
	{"DMZ", "e-dmz", "192.0.2.65/28", "2001:db8:14::1/64", "orange"},
	{"PUBLIC", "vlan60", "203.0.113.1/28", "2001:db8:15::1/64", "yellow"},
	{"PUBLIC2", "vlan61", "203.0.113.17/28", "2001:db8:16::1/64", "yellow"},
	{"BACKUP", "e-backup", "192.0.2.81/28", "2001:db8:17::1/64", "grey"},
	{"VOIP", "e-voip", "192.0.2.97/28", "2001:db8:18::1/64", "teal"},
	{"CAMERAS", "e-cameras", "192.0.2.113/28", "2001:db8:19::1/64", "pink"},
	{"NVR", "e-nvr", "192.0.2.129/28", "2001:db8:1a::1/64", "pink"},
	{"VPNCLIENT", "e-vpnclient", "192.0.2.145/28", "2001:db8:1b::1/64", "blue"},
	{"LAB", "br-lab", "192.0.2.161/28", "2001:db8:1c::1/64", "grey"},
	{"INTERNET", "e-wan", "198.51.100.2/24", "2001:db8:ff::2/64", "red"},
	{"VPN", "e-vpn", "192.0.2.178/28", "2001:db8:1d::2/64", "purple"},
	{"IOT", "vlan30", "192.0.2.193/28", "2001:db8:1e::1/64", "orange"},
	{"GUEST", "vlan40", "192.0.2.209/28", "2001:db8:1f::1/64", "yellow"},
	{"KIDS", "vlan50", "192.0.2.225/28", "2001:db8:20::1/64", "pink"},
	{"SITE", "wg0", "192.0.2.241/29", "2001:db8:21::1/64", "green"},
	{"ROAD", "wg1", "192.0.2.249/29", "2001:db8:22::1/64", "teal"},
}

// Ports are the box's Ethernet ports, by their kernel names.
var Ports = []string{"e-trust", "e-mgmt", "e-srv-a", "e-srv-b", "e-printers", "e-dmz", "e-backup", "e-voip", "e-cameras",
	"e-nvr", "e-vpnclient", "e-lab", "e-wan", "e-vpn", "e-trunk"}

// Keys are the tunnels' keys, made once per run.
type Keys struct{ WG0, WG1, SitePub, PhonePub, LaptopPub string }

// Acks are the warnings the topology raises and means: the trunk is in no zone, as its VLANs are; the WAN's MSS
// row clamps what it can see; and the public pairs are stateless on a WAN with a return path, which their
// replies don't need; and the masquerade and the port forward on the WAN are for IPv4 only (W-FW-73), as the
// reference has no IPv6 translation.
const Acks = "W-FW-01,W-FW-35,W-FW-36,W-FW-73"

// Lines is the topology as CLI lines. Secrets, the tunnels' private keys and the users' passwords, are typed as
// values, as an operator would. The last two lines are the commit, with a confirm time, and the confirm.
func Lines(k Keys, alicePW, bobPW, aliceKey string) []string {
	l := []string{
		"/system/identity set name=ref-box",
		"/system/note set note=\"lab box: the reference topology\"",
	}
	for _, p := range Ports {
		l = append(l, "/interface/ethernet add default-name="+p)
	}
	l = append(l,
		`/interface/ethernet set e-wan comment="uplink, with a comma" mtu=1500`,
		"/interface/bond add name=bond0 mode=active-backup slaves=e-srv-a,e-srv-b miimon=100ms",
		"/interface/bridge add name=br-lab",
		"/interface/bridge/port add interface=e-lab bridge=br-lab",
		"/interface/vlan add name=vlan30 parent=e-trunk vlan-id=30",
		"/interface/vlan add name=vlan40 parent=e-trunk vlan-id=40",
		"/interface/vlan add name=vlan50 parent=e-trunk vlan-id=50",
		"/interface/vlan add name=vlan60 parent=e-trunk vlan-id=60",
		"/interface/vlan add name=vlan61 parent=e-trunk vlan-id=61",
		"/interface/loopback add name=lo1",
		"/interface/wireguard add name=wg0 listen-port=51820 private-key="+k.WG0+" allow-from=INTERNET mtu=1420",
		"/interface/wireguard add name=wg1 listen-port=51821 private-key="+k.WG1+" allow-from=INTERNET mss-clamp=pmtu",
		"/interface/wireguard/peer add interface=wg0 name=site public-key="+k.SitePub+" endpoint-address=203.0.113.200 endpoint-port=51820 allowed-address=192.0.2.240/29,203.0.113.64/27,2001:db8:21::/64,2001:db8:121::/48 persistent-keepalive=25",
		"/interface/wireguard/peer add interface=wg1 name=phone public-key="+k.PhonePub+" allowed-address=192.0.2.250/32,2001:db8:22::a/128",
		"/interface/wireguard/peer add interface=wg1 name=laptop public-key="+k.LaptopPub+" allowed-address=192.0.2.251/32,2001:DB8:22:0:0:0:0:B/128",
	)
	for _, z := range Zones {
		l = append(l, "/ip/address add interface="+z.Dev+" address="+z.V4, "/ipv6/address add interface="+z.Dev+" address="+z.V6+" no-dad=yes")
	}
	l = append(l,
		"/ip/address add interface=lo1 address=203.0.113.129/32",
		"/ipv6/address add interface=lo1 address=2001:db8:fe::1/128",
		"/ip/neighbor add interface=e-printers address=192.0.2.50 mac-address=02:00:5e:00:53:50",
		"/ip/settings set log-martians=yes",
		"/routing/table add name=vpn",
		"/ip/route add dst-address=0.0.0.0/0 gateway=198.51.100.1",
		"/ipv6/route add dst-address=::/0 gateway=2001:db8:ff::1",
		"/ip/route add dst-address=0.0.0.0/0 gateway=192.0.2.177 routing-table=vpn",
		"/ipv6/route add dst-address=::/0 gateway=2001:db8:1d::1 routing-table=vpn",
		"/ip/route add dst-address=203.0.113.64/27 gateway=wg0",
		"/ipv6/route add dst-address=2001:db8:121::/48 gateway=wg0",
		"/ip/route add dst-address=203.0.113.96/27 type=blackhole",
		"/ipv6/route add dst-address=2001:db8:dead::/48 type=unreachable",
		// The VPN client zone leaves only by the VPN: its table never falls through to main.
		"/routing/rule add src-address=192.0.2.144/28 action=lookup-only-in-table table=vpn",
		"/routing/rule add src-address=2001:db8:1b::/64 action=lookup-only-in-table table=vpn",
	)
	for _, z := range Zones {
		line := "/firewall/zone add name=" + z.Zone + " color=" + z.Colour + " interfaces=" + z.Dev
		switch z.Zone {
		case "MGMT":
			line += " management=ssh management-src-alias=admins"
		case "DMZ":
			line += ",lo1"
		case "INTERNET":
			line += " rpf=loose role=wan"
		// The VPN client's uplink has the default route too, so it says what it is (W-FW-62).
		case "VPN":
			line += " role=vpn"
		}
		l = append(l, line)
	}
	l = append(l,
		"/firewall/alias-list add name=admins type=network",
		"/firewall/alias-list/entry add alias=admins address=192.0.2.16/28",
		"/firewall/alias-list/entry add alias=admins address=2001:db8:11::/64",
		"/firewall/alias-list add name=nas type=host entries=192.0.2.34,2001:db8:12::34",
		"/firewall/service-list add name=printing protocol=tcp dst-port=9100,631",
	)
	rule := func(name, from, to, rest string) string {
		return "/firewall/rule add name=" + name + " from=" + from + " to=" + to + " " + rest
	}
	l = append(l,
		rule("trust-out", "TRUST", "INTERNET", "action=accept"),
		rule("trust-servers", "TRUST", "SERVERS", "protocol=tcp dst-port=22,443"),
		rule("trust-print", "TRUST", "PRINTERS", "dst-service=printing"),
	)
	for _, z := range []string{"TRUST", "SERVERS", "IOT", "DMZ", "GUEST"} {
		l = append(l, rule("mgmt-"+strings.ToLower(z), "MGMT", z, "protocol=tcp dst-port=22"))
	}
	l = append(l,
		rule("iot-out", "IOT", "INTERNET", "protocol=tcp dst-port=443"),
		rule("guest-out", "GUEST", "INTERNET", "protocol=tcp dst-port=80,443"),
		rule("kids-out", "KIDS", "INTERNET", "protocol=tcp dst-port=80,443"),
		rule("servers-out", "SERVERS", "INTERNET", "protocol=tcp dst-port=443"),
		rule("backup-nas", "BACKUP", "SERVERS", "protocol=tcp dst-port=22 dst-alias=nas"),
		rule("voip-out", "VOIP", "INTERNET", "protocol=udp dst-port=5060"),
		rule("cameras-nvr", "CAMERAS", "NVR", "protocol=tcp dst-port=554"),
		rule("nvr-out", "NVR", "INTERNET", "protocol=tcp dst-port=443"),
		rule("dmz-in", "INTERNET", "DMZ", "protocol=tcp dst-port=443"),
		rule("dmz-dns", "DMZ", "INTERNET", "protocol=udp dst-port=53"),
		rule("clients-vpn", "VPNCLIENT", "VPN", "action=accept"),
		rule("site-trust", "SITE", "TRUST", "protocol=tcp dst-port=443"),
		rule("road-servers", "ROAD", "SERVERS", "protocol=tcp dst-port=22"),
		rule("admin-ping", "MGMT", "self", "protocol=icmp src-alias=admins"),
		"/firewall/policy add from=LAB to=INTERNET default-action=accept",
		"/firewall/policy add from=LAB to=TRUST default-action=reject",
	)
	for _, p := range []string{"PUBLIC", "PUBLIC2"} {
		l = append(l,
			"/firewall/policy add from=INTERNET to="+p+" tracking=stateless",
			"/firewall/policy add from="+p+" to=INTERNET tracking=stateless",
			rule("in-"+strings.ToLower(p), "INTERNET", p, "protocol=tcp dst-port=443"),
			rule("back-"+strings.ToLower(p), p, "INTERNET", "protocol=tcp src-port=443"),
		)
	}
	l = append(l,
		"/firewall/nat add name=masq action=masquerade out-interface=e-wan src-address=192.0.2.0/24",
		"/firewall/nat add name=web-dmz action=dest-nat in-interface=e-wan dst-address=198.51.100.2 protocol=tcp dst-port=8443 to-addresses=192.0.2.66 to-ports=443 companion-accept=yes",
		"/firewall/mangle add name=wan-mss chain=forward action=change-mss new-mss=clamp-to-pmtu out-interface=e-wan protocol=tcp tcp-flags=syn",
		"/firewall/settings set log-unzoned-deny=yes",
		"/firewall/conntrack set tcp-established-timeout=172800",
		"/system/user add name=alice group=full allowed-address=192.0.2.16/28,2001:db8:11::/64 password="+alicePW,
		"/system/user add name=bob group=read allowed-address=192.0.2.0/28 password="+bobPW,
		`/system/user/ssh-key add user=alice key="`+aliceKey+`"`,
		"/system/user/settings set lockout-threshold=4 lockout-ipv6-prefix=56",
		"/system/service/ssh set port=22,2222 allowed-from=192.0.2.16/28,2001:db8:11::/64 log-level=VERBOSE",
		"/system/shell set idle-timeout=30m",
		"/commit confirm=5m acknowledge="+Acks+" message=topology",
		"/confirm",
	)
	return l
}
