package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"flintwall.org/flintwall/internal/login"
)

// The zone a fresh install's management port is in.
const managementZone = "management"

// FirstUserName is the first config's first user, in group full (A-460).
const FirstUserName = "admin"

// FirstUser is who the first config lets log in: the installer's keys and password, from the
// addresses the management port is on (A-460). The password is the argon2id hash the
// installer made, which the core stores as it is.
type FirstUser struct {
	Keys         []string
	Allowed      []string
	PasswordHash string
}

// FirstUserFrom is the first user for a management port's MGMT_IPV4 and MGMT_IPV6, and the
// installer's keys, one per line, and its password's argon2id hash. A static address allows its own prefix, and an address from
// DHCP or SLAAC its whole family, as which prefix it will be isn't known. Nil only when there's
// neither key nor password. With no address to log in from (no management port, or both families
// none) the user is still made, allowed from loopback alone: a console login ignores the allowed
// addresses, and a user the schema needs one for must not be an open door.
func FirstUserFrom(ipv4, ipv6, keys, hash string) (*FirstUser, error) {
	u := &FirstUser{}
	if hash = strings.TrimSpace(hash); hash != "" {
		if !login.ValidHash(hash) {
			return nil, errors.New("the installer's password isn't an argon2id hash")
		}
		u.PasswordHash = hash
	}
	for _, l := range strings.Split(keys, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if !validKey(l) {
			return nil, fmt.Errorf("a line starting %q isn't a single OpenSSH public key", firstWord(l))
		}
		// Once: the core refuses the whole first config for a key it already has.
		if c := canonicalKey(l); !slices.ContainsFunc(u.Keys, func(have string) bool { return canonicalKey(have) == c }) {
			u.Keys = append(u.Keys, l)
		}
	}
	for _, v := range []struct{ mode, whole string }{{ipv4, "0.0.0.0/0"}, {ipv6, "::/0"}} {
		switch v.mode {
		case "", "none":
		case "dhcp", "auto":
			u.Allowed = append(u.Allowed, v.whole)
		default:
			p, err := netip.ParsePrefix(v.mode)
			if err != nil {
				return nil, fmt.Errorf("the management address %q: %w", v.mode, err)
			}
			u.Allowed = append(u.Allowed, p.Masked().String())
		}
	}
	if len(u.Keys) == 0 && u.PasswordHash == "" {
		return nil, nil
	}
	if len(u.Allowed) == 0 {
		u.Allowed = []string{"127.0.0.0/8", "::1/128"}
	}
	return u, nil
}

func firstWord(l string) string {
	if f := strings.Fields(l); len(f) > 0 {
		return f[0]
	}
	return ""
}

var portNameRe = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)

type firstRow struct {
	Path   string         `json:"path"`
	Fields map[string]any `json:"fields"`
}

// FirstConfig is a fresh install's config, for the core to commit once: everything denied, except what
// the boot's fixed table lets in, on the same port. It's the same set of things on purpose, so the core
// taking over changes nothing anyone can see. See flintwall_bootstrap, in bootstrap.nft.in, and A-99.
//
//   - Management is the zone's own grant, as 04-firewall.md says the installer's is.
//   - Forwarding is off, as there's nothing to forward between yet. A commit that gives the box zones
//     to route between turns it on, in the open, rather than a fresh install having it on behind the
//     firewall alone.
//   - The port's IPv6 settings are here because the core writes those on every port, row or no row, and
//     its defaults would undo a port set to no IPv6, or to SLAAC.
//   - The port's static addresses and default routes are here when there are some, as ordinary rows with
//     management-from=config, so the port can be one WAN of several (MgmtRows, A-5131). The boot's own
//     service still sets them first, on every boot (A-73), and a family from DHCP or SLAAC stays the boot's.
//   - The first user, admin, in group full, with the installer's keys and password hash (A-460).
//     It's who logs in first, as from M6 root has no login over SSH or on the console.
//
// port is a kernel name, or none for a box with no management port, which gets no zone or rule, but
// still its user. ipv6 is the port's MGMT_IPV6: none, auto, dhcp, or an address. user may be nil.
func FirstConfig(port, hostname, ipv6 string, user *FirstUser) ([]byte, error) {
	return FirstConfigWith(port, hostname, ipv6, user, nil)
}

// FirstConfigWith is FirstConfig with the console row an install with other consoles has (ConsoleRow), or nil.
func FirstConfigWith(port, hostname, ipv6 string, user *FirstUser, console *firstRow, extra ...*firstRow) ([]byte, error) {
	if !hostRe.MatchString(hostname) {
		return nil, fmt.Errorf("hostname %q is not a DNS label", hostname)
	}
	rows := []firstRow{
		{"/system/identity", map[string]any{"name": hostname}},
		{"/ip/settings", map[string]any{"forward": false}},
		{"/ipv6/settings", map[string]any{"forward": false}},
	}
	if port != "none" {
		if !portNameRe.MatchString(port) {
			return nil, fmt.Errorf("%q is not an interface's name", port)
		}
		self := func(name string, fields map[string]any) firstRow {
			row := map[string]any{"name": name, "from": managementZone, "to": "self", "action": "accept"}
			for k, v := range fields {
				row[k] = v
			}
			return firstRow{"/firewall/rule", row}
		}
		rows = append(rows,
			firstRow{"/firewall/zone", map[string]any{
				"name": managementZone, "interfaces": []string{port}, "management": []string{"ssh", "web"},
				// The role says what the port is: no per-source default on its pairs, and a wan zone accepting into it is
				// W-FW-68. Left at internal, a fresh box's dry runs list W-FW-62 (A-863).
				"role": "management",
			}},
			self("management-ping", map[string]any{"protocol": []string{"icmp"}, "icmp-type": []string{"echo-request"}}),
			// Replies to the DHCP clients, for when the management address comes from a server.
			self("management-dhcp", map[string]any{"family": "ipv4", "protocol": []string{"udp"}, "src-port": []string{"67"}, "dst-port": []string{"68"}}),
			self("management-dhcp6", map[string]any{"family": "ipv6", "protocol": []string{"udp"}, "src-address": []string{"fe80::/10"}, "src-port": []string{"547"}, "dst-port": []string{"546"}}),
		)
		switch ipv6 {
		case "none":
			rows = append(rows, firstRow{"/ipv6/settings/interface", map[string]any{"interface": port, "disable-ipv6": true}})
		case "auto":
			rows = append(rows, firstRow{"/ipv6/settings/interface", map[string]any{"interface": port, "accept-ra": "2"}})
		}
	}
	// The user comes whatever the port: an install made to be configured from the console has a
	// password and no port, and nobody could log in without it.
	if user != nil {
		fields := map[string]any{"name": FirstUserName, "group": "full", "allowed-address": user.Allowed}
		if user.PasswordHash != "" {
			fields["password-hash"] = user.PasswordHash
		}
		rows = append(rows, firstRow{"/system/user", fields})
		for _, k := range user.Keys {
			rows = append(rows, firstRow{"/system/user/ssh-key", map[string]any{"user": FirstUserName, "key": k}})
		}
	}
	if console != nil {
		rows = append(rows, *console)
	}
	for _, r := range extra {
		if r == nil {
			continue
		}
		if r.Path == "/ip/settings" {
			// One row of a singleton: its fields go with the forwarding ones above.
			for k, v := range r.Fields {
				rows[1].Fields[k] = v
			}
			continue
		}
		rows = append(rows, *r)
	}
	data, err := json.MarshalIndent(map[string]any{"format": "flintwall-first-config", "rows": rows}, "", "\t")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// SettingsRow is the first config's /system/settings row for an install whose answer turned the module lock off or
// preloaded every module (A-2745): only the fields that differ from the defaults, so an install with the
// defaults has no row. lock and preload are "" for the default.
func SettingsRow(lock, preload string) (*firstRow, error) {
	f := map[string]any{}
	switch lock {
	case "", "yes":
	case "no":
		// A bool since the v3 renames: the string "no" is refused and the core cannot start (P7C-2).
		f["module-lock"] = false
	default:
		return nil, fmt.Errorf("module-lock %q is not yes or no", lock)
	}
	switch preload {
	case "", "in-use":
	case "all":
		f["preload-modules"] = "all"
	default:
		return nil, fmt.Errorf("preload-modules %q is not in-use or all", preload)
	}
	if len(f) == 0 {
		return nil, nil
	}
	return &firstRow{Path: "/system/settings", Fields: f}, nil
}

// mgmtComment is the comment of the rows MgmtRows makes, so an operator can tell where they came from.
const mgmtComment = "management port, from the installer's record"

// MgmtRows is the management port's ethernet row, static addresses and default routes as config rows, and
// management-from=config, for the first config (A-5131): the same address, flags and gateway net-apply sets
// from net.conf, so the core's first apply adopts them as they are. ipv4 and ipv6 are MGMT_IPV4 and
// MGMT_IPV6, gw4 and gw6 their gateways or empty. A family that isn't a static address (none, dhcp, auto) has
// no rows and stays the boot's; with neither family static there's nothing here at all, and the box keeps
// management-from=boot (A-5135). An IPv6 address has no-dad, as net-apply's nodad; a link-local gateway is
// written with its interface.
func MgmtRows(port, ipv4, gw4, ipv6, gw6 string) ([]*firstRow, error) {
	if port == "none" || port == "" {
		return nil, nil
	}
	if !portNameRe.MatchString(port) {
		return nil, fmt.Errorf("%q is not an interface's name", port)
	}
	var out []*firstRow
	// The port's own ethernet row, with nothing but its names: the address rows name the port, and with no
	// row defining it the checks warn W-ADDR-IFACE on every commit of a fresh box, and a VLAN over the port
	// is refused (A-5190). The name is the one it has, so the row sets nothing the port doesn't already
	// have; it is written out so the row reads as every other named row does (A-5482).
	eth := &firstRow{"/interface/ethernet", map[string]any{"default-name": port, "name": port}}
	for _, fam := range []struct {
		addr, gw, dst string
		v6            bool
	}{{ipv4, gw4, "0.0.0.0/0", false}, {ipv6, gw6, "::/0", true}} {
		p, err := netip.ParsePrefix(strings.TrimSpace(fam.addr))
		if err != nil || p.Addr().Is6() != fam.v6 {
			continue // none, dhcp or auto: the boot's (A-5135)
		}
		a := map[string]any{"address": p.String(), "interface": port, "comment": mgmtComment}
		if fam.v6 {
			a["no-dad"] = true
		}
		if len(out) == 0 {
			out = append(out, eth)
		}
		path := "/ip/address"
		if fam.v6 {
			path = "/ipv6/address"
		}
		out = append(out, &firstRow{path, a})
		gw := strings.TrimSpace(fam.gw)
		if gw == "" {
			continue
		}
		g, err := netip.ParseAddr(gw)
		if err != nil || g.Is6() != fam.v6 {
			return nil, fmt.Errorf("the management gateway %q isn't an address of its family", gw)
		}
		if g.Is6() && g.IsLinkLocalUnicast() {
			gw = g.String() + "%" + port
		}
		out = append(out, &firstRow{map[bool]string{false: "/ip/route", true: "/ipv6/route"}[fam.v6], map[string]any{"dst-address": fam.dst, "gateway": []string{gw}, "comment": mgmtComment}})
	}
	if len(out) == 0 {
		return nil, nil
	}
	return append(out, &firstRow{"/ip/settings", map[string]any{"management-from": "config"}}), nil
}
