// Package netlabsmall is the network lab's small fixture, "netlab-small" (test/netlab, A-4700): six networks on a
// box with six ports (LAN, DMZ, PUBLIC, IOT, CCTV and the WAN), as the CLI lines an operator would type, with test
// data in every place the web interface shows it: zone colours, aliases of each kind with comments, services,
// rules between the zones that use them, NAT (a masquerade and two port forwards), DHCP with a static lease, the
// resolver, and a few users and a group. It is its own fixture, in the style of reftopo, and the lab's hosts
// (test/netlab/hosts.conf) and its policy matrix (test/netlab/matrix.conf) are written to match it by hand.
//
// Addresses: the three IPv4 documentation /24s cannot hold six /24s and an internet, so each inside network is a
// /26 of 192.0.2.0/24 or 203.0.113.0/24, the WAN a /26 of 198.51.100.0/24, and the simulated internet the rest
// (198.51.100.128/25, 203.0.113.128/26 and 2001:db8:f0::/48) (A-4701). Documentation addresses only.
package netlabsmall

import "strings"

// Net is one network: its zone, the box's port and addresses on it, and the zone's colour.
type Net struct {
	Zone, Dev, V4, V6, Colour, Comment string
}

// Nets are the six networks, in the order of Ports.
var Nets = []Net{
	{"LAN", "e-lan", "192.0.2.1/26", "2001:db8:10::1/64", "green", "home devices, addressed by DHCP"},
	{"DMZ", "e-dmz", "192.0.2.193/26", "2001:db8:20::1/64", "orange", "servers the internet reaches by port forward"},
	{"PUBLIC", "e-public", "203.0.113.1/26", "2001:db8:30::1/64", "yellow", "public addresses, routed, no NAT"},
	{"IOT", "e-iot", "192.0.2.65/26", "2001:db8:40::1/64", "teal", "smart devices, addressed by DHCP"},
	{"CCTV", "e-cctv", "192.0.2.129/26", "2001:db8:50::1/64", "pink", "cameras and the recorder, no internet"},
	{"WAN", "e-wan", "198.51.100.2/26", "2001:db8:ff::2/64", "red", "the uplink to the simulated ISP"},
}

// Ports are the box's six test ports, by the names the lines give them.
var Ports = []string{"e-lan", "e-dmz", "e-public", "e-iot", "e-cctv", "e-wan"}

// Acks are the warnings the fixture raises and means: the masquerade and the port forwards are IPv4 only on a
// WAN with IPv6 (W-FW-73), as IPv6 is routed and not translated here; the GB alias has no data until an IP
// database is set up (W-FW-31), so its accept rule matches nothing until then, and the simulated internet's
// addresses have no country (W-FW-33); and the resolver does not validate (W-DNS-1), as the simulated internet's
// names under example.net are not signed by the real zone; and example.org may answer with the box's own PUBLIC
// network (W-DNS-15), which is where its servers are.
const Acks = "W-DNS-1,W-DNS-15,W-FW-31,W-FW-33,W-FW-73"

// Options are what a lab run supplies: the box's kernel names for Ports (empty keeps the names), the users'
// passwords, and extra names the browser may use for the box's web interface (a relay's address).
type Options struct {
	KernelPorts                []string
	AlicePW, BobPW, CarolPW    string
	WebAllowedHosts            []string
	ManagementV4, ManagementV6 string // the management network the users may log in from
	InternetDNS4, InternetDNS6 string // the simulated internet's resolver, the box's upstream
}

// Defaults fills what a run left empty with the lab's values (test/netlab/hosts.conf).
func (o Options) Defaults() Options {
	if o.ManagementV4 == "" {
		o.ManagementV4 = "203.0.113.240/28"
	}
	if o.ManagementV6 == "" {
		o.ManagementV6 = "2001:db8:fd::/64"
	}
	if o.InternetDNS4 == "" {
		o.InternetDNS4 = "198.51.100.153"
	}
	if o.InternetDNS6 == "" {
		o.InternetDNS6 = "2001:db8:f0::53"
	}
	return o
}

// Lines is the fixture as CLI lines, ending with a commit that has a confirm time, and the confirm.
func Lines(o Options) []string {
	o = o.Defaults()
	l := []string{
		"/system/identity set name=netlab-box",
		`/system/note set note="network lab: the netlab-small fixture (test/netlab)"`,
	}
	portComment := map[string]string{
		"e-lan": "LAN switch", "e-dmz": "DMZ switch", "e-public": "public servers", "e-iot": "IoT access point",
		"e-cctv": "camera switch", "e-wan": "uplink to the ISP, with a comma",
	}
	for i, p := range Ports {
		line := "/interface/ethernet add default-name=" + p
		if len(o.KernelPorts) == len(Ports) && o.KernelPorts[i] != p {
			line = "/interface/ethernet add default-name=" + o.KernelPorts[i] + " name=" + p
		}
		l = append(l, line+` comment="`+portComment[p]+`"`)
	}
	for _, n := range Nets {
		l = append(l, "/ip/address add interface="+n.Dev+" address="+n.V4, "/ipv6/address add interface="+n.Dev+" address="+n.V6+" no-dad=yes")
	}
	l = append(l,
		// A first config forwards nothing: a router of networks says so.
		"/ip/settings set forward=yes", "/ipv6/settings set forward=yes",
		`/ip/route add dst-address=0.0.0.0/0 gateway=198.51.100.1 comment="the ISP"`,
		`/ipv6/route add dst-address=::/0 gateway=2001:db8:ff::1 comment="the ISP"`,
	)
	for _, n := range Nets {
		line := "/firewall/zone add name=" + n.Zone + " color=" + n.Colour + " interfaces=" + n.Dev + ` comment="` + n.Comment + `"`
		if n.Zone == "WAN" {
			line += " role=wan rpf=loose"
		}
		l = append(l, line)
	}

	// Aliases: hosts (with entry comments), networks, a range, a country, and one nesting the others.
	l = append(l,
		`/firewall/alias-list add name=nas type=host comment="the file server, a static DHCP lease" entries=192.0.2.10,2001:db8:10::10`,
		`/firewall/alias-list add name=dmz-servers type=host comment="servers the internet may reach"`,
		`/firewall/alias-list/entry add alias=dmz-servers address=192.0.2.194 comment="web server"`,
		`/firewall/alias-list/entry add alias=dmz-servers address=2001:db8:20::194 comment="web server, IPv6"`,
		`/firewall/alias-list/entry add alias=dmz-servers address=192.0.2.195 comment="mail server"`,
		`/firewall/alias-list/entry add alias=dmz-servers address=2001:db8:20::195 comment="mail server, IPv6"`,
		`/firewall/alias-list add name=public-servers type=host comment="the public network's servers" entries=203.0.113.10,203.0.113.11,2001:db8:30::10,2001:db8:30::11`,
		`/firewall/alias-list add name=nvr type=host comment="the video recorder" entries=192.0.2.140,2001:db8:50::140`,
		`/firewall/alias-list add name=cameras type=host comment="a range of camera addresses" entries=192.0.2.130-192.0.2.139`,
		`/firewall/alias-list add name=lan-nets type=network comment="the LAN, both families" entries=192.0.2.0/26,2001:db8:10::/64`,
		`/firewall/alias-list add name=iot-nets type=network entries=192.0.2.64/26,2001:db8:40::/64`,
		`/firewall/alias-list add name=cctv-nets type=network entries=192.0.2.128/26,2001:db8:50::/64`,
		`/firewall/alias-list add name=geo-gb type=geoip geoip-country=GB comment="United Kingdom: needs /firewall/ip-database, empty until then"`,
		`/firewall/alias-list add name=inside type=nested members=lan-nets,iot-nets,cctv-nets comment="every inside network, nested"`,
	)

	// Services: single ports, a range, and groups of others.
	l = append(l,
		`/firewall/service-list add name=rtsp protocol=tcp dst-port=554 comment="camera streams"`,
		`/firewall/service-list add name=web-admin protocol=tcp dst-port=8080,8443`,
		`/firewall/service-list add name=rtp protocol=udp dst-port=10000-10100 comment="a port range"`,
		`/firewall/service-list add name=cctv-view members=rtsp,https comment="watching the cameras"`,
		`/firewall/service-list add name=admin-access members=ssh,https,web-admin`,
		`/firewall/service-list add name=iot-allowed members=https,mqtts,ntp comment="what smart devices need outside"`,
		`/firewall/service-list add name=updates members=dns,http,https,ntp`,
		`/firewall/service-list add name=public-services members=http,https,dns`,
	)

	rule := func(name, from, to, rest string) string {
		return "/firewall/rule add name=" + name + " from=" + from + " to=" + to + " " + rest
	}
	l = append(l,
		rule("lan-out", "LAN", "WAN", `action=accept comment="home devices reach the internet"`),
		rule("lan-dmz", "LAN", "DMZ", "dst-alias=dmz-servers dst-service=admin-access"),
		rule("lan-cctv", "LAN", "CCTV", `dst-alias=nvr dst-service=cctv-view comment="watch the cameras on the recorder"`),
		rule("lan-public", "LAN", "PUBLIC", "dst-alias=public-servers dst-service=public-services"),
		rule("lan-dns", "LAN", "self", "dst-service=dns"),
		rule("iot-dns", "IOT", "self", "dst-service=dns"),
		rule("iot-out", "IOT", "WAN", "dst-service=iot-allowed"),
		rule("iot-nas-reject", "IOT", "LAN", `dst-alias=nas action=reject log=yes comment="smart devices never reach the file server: refused and logged"`),
		rule("cctv-no-cloud", "CCTV", "WAN", `action=drop log=yes comment="cameras never phone home"`),
		rule("dmz-out", "DMZ", "WAN", "dst-service=updates"),
		rule("public-out", "PUBLIC", "WAN", "dst-service=updates"),
		rule("wan-dmz-v6", "WAN", "DMZ", `family=ipv6 dst-alias=dmz-servers dst-service=web comment="IPv6 reaches the DMZ directly, with no NAT"`),
		rule("wan-dmz-ssh-gb", "WAN", "DMZ", `src-alias=geo-gb dst-service=ssh comment="SSH from the UK only: matches nothing until the IP database is loaded"`),
		rule("wan-public", "WAN", "PUBLIC", "dst-alias=public-servers dst-service=public-services"),
		rule("wan-ping", "WAN", "self", "dst-service=ping"),
		rule("inside-ping", "LAN", "self", "src-alias=inside dst-service=ping"),
		"/firewall/policy add from=WAN to=LAN default-action=drop log-default=yes comment=\"nothing starts from the internet\"",
		"/firewall/policy add from=WAN to=DMZ default-action=drop log-default=yes",
		"/firewall/policy add from=IOT to=LAN default-action=reject log-default=yes",
		"/firewall/policy add from=CCTV to=WAN default-action=drop log-default=yes",
		`/firewall/nat add name=masq action=masquerade out-interface=e-wan src-address=192.0.2.0/24 comment="inside IPv4 leaves as the WAN address"`,
		`/firewall/nat add name=dmz-web action=dest-nat in-interface=e-wan dst-address=198.51.100.2 protocol=tcp dst-port=8080 to-addresses=192.0.2.194 to-ports=80 companion-accept=yes comment="port forward to the DMZ web server"`,
		`/firewall/nat add name=dmz-https action=dest-nat in-interface=e-wan dst-address=198.51.100.2 protocol=tcp dst-port=8443 to-addresses=192.0.2.194 to-ports=443 companion-accept=yes`,
	)

	// DHCP on the LAN and the IoT network, with a static lease for the file server; the resolver for both. The
	// public servers' names (example.org) answer with the box's own PUBLIC network, which rebinding protection
	// strips from an upstream's answer unless the domain is allowed.
	l = append(l,
		"/ip/pool add name=lan-pool ranges=192.0.2.32-192.0.2.62",
		"/ip/pool add name=iot-pool ranges=192.0.2.96-192.0.2.126",
		"/ip/dhcp-server add name=lan interface=e-lan address-pool=lan-pool lease-time=1h",
		"/ip/dhcp-server add name=iot interface=e-iot address-pool=iot-pool lease-time=30m",
		"/ip/dhcp-server/network add address=192.0.2.0/26 gateway=self dns-server=self domain=lan.example.net",
		"/ip/dhcp-server/network add address=192.0.2.64/26 gateway=self dns-server=self domain=iot.example.net",
		"/ip/dhcp-server/lease add server=lan mac-address=02:00:5e:10:00:0a address=192.0.2.10 host-name=nas",
		"/ip/dns set servers="+o.InternetDNS4+","+o.InternetDNS6+" listen-address=192.0.2.1,2001:db8:10::1,192.0.2.65,2001:db8:40::1 dnssec=no rebind-allow-domains=example.org",
		"/ip/dns/access add src-type=zone zone=LAN action=allow",
		"/ip/dns/access add src-type=zone zone=IOT action=allow",
	)

	// Users and a group of the fixture's own.
	from := o.ManagementV4 + "," + o.ManagementV6
	l = append(l,
		`/system/user/group add name=operators path-rules=/:read,/firewall:read,/firewall:write permissions=commit,tools login-channels=ssh,web comment="may change the firewall"`,
		"/system/user add name=alice group=full allowed-address="+from+" password="+o.AlicePW,
		"/system/user add name=bob group=read allowed-address="+from+" password="+o.BobPW,
		"/system/user add name=carol group=operators allowed-address="+from+" password="+o.CarolPW,
	)
	if len(o.WebAllowedHosts) > 0 {
		l = append(l, "/system/service/web set allowed-hosts="+strings.Join(o.WebAllowedHosts, ","))
	}
	l = append(l,
		"/commit confirm=5m acknowledge="+Acks+" message=\"netlab-small\"",
		"/confirm",
	)
	return l
}
