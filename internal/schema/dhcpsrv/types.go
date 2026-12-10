// Package dhcpsrv declares the DHCP servers of both families, on Kea (A-301), and the DHCP relays
// (A-304): /ip/dhcp-server and /ipv6/dhcp-server with their networks, static leases, options, classes
// and settings, /ip/pool, and /ip/dhcp-relay and /ipv6/dhcp-relay.
package dhcpsrv

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema"
)

// Paths.
const (
	ServerPath    = "/ip/dhcp-server"
	NetworkPath   = "/ip/dhcp-server/network"
	LeasePath     = "/ip/dhcp-server/lease"
	OptionPath    = "/ip/dhcp-server/option"
	ClassPath     = "/ip/dhcp-server/class"
	SettingsPath  = "/ip/dhcp-server/settings"
	ActivePath    = "/ip/dhcp-server/active"
	HistoryPath   = "/ip/dhcp-server/lease-history"
	PoolPath      = "/ip/pool"
	Server6Path   = "/ipv6/dhcp-server"
	Lease6Path    = "/ipv6/dhcp-server/lease"
	Option6Path   = "/ipv6/dhcp-server/option"
	Class6Path    = "/ipv6/dhcp-server/class"
	Settings6Path = "/ipv6/dhcp-server/settings"
	Active6Path   = "/ipv6/dhcp-server/active"
	History6Path  = "/ipv6/dhcp-server/lease-history"
	RelayPath     = "/ip/dhcp-relay"
	Relay6Path    = "/ipv6/dhcp-relay"
)

const (
	live    = schema.Live
	general = "General"
)

func f(name string, t schema.Type, def any, group, help string) schema.Field {
	return schema.Field{Name: name, Type: t, Default: def, Impact: live, Group: group, Help: help}
}

func req(name string, t schema.Type, group, help string) schema.Field {
	return schema.Field{Name: name, Type: t, Required: true, Impact: live, Group: group, Help: help}
}

func st(name string, t schema.Type, help string) schema.StatusField {
	return schema.StatusField{Name: name, Type: t, Help: help}
}

func sample(t schema.StringType, s string) schema.StringType {
	t.Sample = s
	return t
}

var (
	anyStr  = schema.String(256)
	counter = schema.Int(0, 1<<62)
	list    = schema.List(schema.String(256), 0)
	ipv4    = schema.IPType{Family: "ipv4"}
	ipv6    = schema.IPType{Family: "ipv6"}
	prefix4 = schema.PrefixType{Family: "ipv4"}
	prefix6 = schema.PrefixType{Family: "ipv6"}
	range4  = schema.RangeType{Family: "ipv4"}
	// Lifetime is what Kea hands out, in whole seconds up to its 32-bit field. unlimited is
	// 0xffffffff, which RFC 2131 and RFC 8415 both read as infinity.
	Lifetime = schema.Or(schema.Duration(10*time.Second, 4294967294*time.Second), "unlimited")
	// Timer is a renew or rebind time: a duration, or auto, which is a share of the lifetime.
	Timer = schema.Or(schema.Duration(time.Second, 4294967294*time.Second), "auto")
	// Percent is a share of a lifetime, in hundredths of a percent, as Kea takes a fraction.
	Percent = schema.Int(1, 10000).In("hundredths of a percent")
)

var nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$`)

// Name is a row's name, as other rows refer to it.
var Name = schema.Matching(63, nameRE.String(), "must be 1 to 63 letters, digits, dashes and underscores, starting with a letter or digit")

// ClientID is a DHCPv4 client identifier, option 61, written as hex bytes with colons: its first
// byte is the type, 1 for a MAC.
var ClientID = sample(schema.Canonical(767, func(s string) (string, error) {
	b, err := ParseHex(s)
	if err != nil || len(b) < 2 || len(b) > 255 {
		return "", errors.New("must be 2 to 255 bytes in hex, such as 01:02:00:00:00:00:01")
	}
	return FormatHex(b), nil
}), "01:02:00:00:00:00:01")

// DUID is a DHCPv6 client's DUID, as hex bytes with colons.
var DUID = sample(schema.Canonical(410, func(s string) (string, error) {
	b, err := ParseHex(s)
	if err != nil || len(b) < 3 || len(b) > 130 {
		return "", errors.New("must be 3 to 130 bytes in hex, such as 00:03:00:01:02:00:00:00:00:01")
	}
	return FormatHex(b), nil
}), "00:03:00:01:02:00:00:00:00:01")

// AgentID is a relay agent's circuit or remote id: text, or hex bytes written 0x....
var AgentID = sample(schema.Canonical(512, func(s string) (string, error) {
	if b, ok := strings.CutPrefix(strings.ToLower(s), "0x"); ok {
		raw, err := hex.DecodeString(b)
		if err != nil || len(raw) == 0 || len(raw) > 255 {
			return "", errors.New("must be text, or 1 to 255 bytes as 0x followed by hex")
		}
		return "0x" + b, nil
	}
	if s == "" || len(s) > 255 {
		return "", errors.New("must be 1 to 255 characters of text, or 0x followed by hex")
	}
	return s, nil
}), "eth1")

// ParseAgentID is an agent id's bytes: text as it is, or 0x followed by hex. Hex that does not
// decode (an odd number of digits, a stray character) is an error, not an empty id.
func ParseAgentID(s string) ([]byte, error) {
	if b, ok := strings.CutPrefix(s, "0x"); ok {
		raw, err := hex.DecodeString(b)
		if err != nil || len(raw) == 0 {
			return nil, fmt.Errorf("%q is not 0x followed by whole bytes of hex", s)
		}
		return raw, nil
	}
	return []byte(s), nil
}

// AgentIDBytes is an agent id's bytes, for a value the schema has already checked (AgentID refuses
// bad hex); a bad one gives nil. Code that reads a value not so checked uses ParseAgentID.
func AgentIDBytes(s string) []byte {
	b, _ := ParseAgentID(s)
	return b
}

// ParseHex reads bytes written with or without colons, or as 0x....
func ParseHex(s string) ([]byte, error) {
	s = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "0x")
	s = strings.ReplaceAll(strings.ReplaceAll(s, ":", ""), " ", "")
	if s == "" {
		return nil, errors.New("empty")
	}
	return hex.DecodeString(s)
}

// FormatHex writes bytes as lower-case hex with colons, as Kea writes identifiers.
func FormatHex(b []byte) string {
	parts := make([]string, len(b))
	for i, x := range b {
		parts[i] = fmt.Sprintf("%02x", x)
	}
	return strings.Join(parts, ":")
}

// Hostname is a host name a reservation gives: a DNS label, or a dotted name of them.
var Hostname = sample(schema.Canonical(253, func(s string) (string, error) {
	s = strings.ToLower(strings.TrimSuffix(s, "."))
	for _, l := range strings.Split(s, ".") {
		if !ValidLabel(l) {
			return "", errors.New("must be a DNS name: labels of 1 to 63 letters, digits and dashes, not starting or ending with a dash")
		}
	}
	return s, nil
}), "printer")

// DomainName is a domain, as options 15 and 119 and DHCPv6's 24 carry.
var DomainName = Hostname

// ValidLabel says whether s is one DNS label.
func ValidLabel(s string) bool {
	if len(s) == 0 || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}
	return true
}

// HostRange is the host part of an IPv6 range, such as ::1000-::1fff, taken within a /64.
var HostRange = sample(schema.Canonical(83, func(s string) (string, error) {
	a, b, ok := strings.Cut(s, "-")
	if !ok {
		return "", errors.New("must be a host part range, such as ::1000-::1fff")
	}
	first, err1 := netip.ParseAddr(strings.TrimSpace(a))
	last, err2 := netip.ParseAddr(strings.TrimSpace(b))
	if err1 != nil || err2 != nil || !first.Is6() || !last.Is6() || first.Zone() != "" || last.Zone() != "" {
		return "", errors.New("must be a host part range, such as ::1000-::1fff")
	}
	f16, l16 := first.As16(), last.As16()
	for i := 0; i < 8; i++ {
		if f16[i] != 0 || l16[i] != 0 {
			return "", errors.New("must be within the last 64 bits, such as ::1000-::1fff")
		}
	}
	if last.Less(first) {
		return "", errors.New("must have its first address before its last")
	}
	return first.String() + "-" + last.String(), nil
}), "::1000-::1fff")

// HostPart is the host part of an IPv6 address, within a /64, such as ::50.
var HostPart = sample(schema.Canonical(39, func(s string) (string, error) {
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is6() || a.Zone() != "" {
		return "", errors.New("must be the host part of an address, such as ::50")
	}
	b := a.As16()
	for i := 0; i < 8; i++ {
		if b[i] != 0 {
			return "", errors.New("must be within the last 64 bits, such as ::50")
		}
	}
	return a.String(), nil
}), "::50")

// PoolRange is an IPv4 range, first-last, or a prefix, which stands for its whole range.
var PoolRange = sample(schema.Canonical(64, func(s string) (string, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		if !p.Addr().Is4() || p.Masked() != p {
			return "", errors.New("must be an IPv4 prefix with no host bits, or a range")
		}
		return p.String(), nil
	}
	v, err := range4.Normalize(s)
	if err != nil {
		return "", err
	}
	return v.Str(), nil
}), "192.0.2.100-192.0.2.199")

// RangeBounds reads a pool range's first and last address.
func RangeBounds(s string) (netip.Addr, netip.Addr, bool) {
	if p, err := netip.ParsePrefix(s); err == nil {
		first := p.Masked().Addr()
		last := first
		b := last.As4()
		host := uint32(1)<<(32-p.Bits()) - 1
		n := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
		n |= host
		last = netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)})
		return first, last, true
	}
	a, b, ok := strings.Cut(s, "-")
	if !ok {
		return netip.Addr{}, netip.Addr{}, false
	}
	first, err1 := netip.ParseAddr(a)
	last, err2 := netip.ParseAddr(b)
	return first, last, err1 == nil && err2 == nil
}

// Route is one classless route, option 121: a prefix and the router for it.
var Route = sample(schema.Canonical(64, func(s string) (string, error) {
	p, gw, err := ParseRoute(s)
	if err != nil {
		return "", err
	}
	return p.String() + "," + gw.String(), nil
}), "198.51.100.0/24,192.0.2.1")

// ParseRoute reads prefix,gateway.
func ParseRoute(s string) (netip.Prefix, netip.Addr, error) {
	bad := errors.New("must be an IPv4 prefix and its router, such as 198.51.100.0/24,192.0.2.1")
	a, b, ok := strings.Cut(s, ",")
	if !ok {
		return netip.Prefix{}, netip.Addr{}, bad
	}
	p, err1 := netip.ParsePrefix(strings.TrimSpace(a))
	gw, err2 := netip.ParseAddr(strings.TrimSpace(b))
	if err1 != nil || err2 != nil || !p.Addr().Is4() || !gw.Is4() || p.Masked() != p {
		return netip.Prefix{}, netip.Addr{}, bad
	}
	return p, gw, nil
}

// MACPrefix is the first bytes of a MAC address, for a class: 1 to 6 bytes with colons.
var MACPrefix = sample(schema.Canonical(17, func(s string) (string, error) {
	b, err := ParseHex(s)
	if err != nil || len(b) == 0 || len(b) > 6 {
		return "", errors.New("must be 1 to 6 bytes of a MAC address, such as 00:1b:63")
	}
	return FormatHex(b), nil
}), "00:1b:63")

// Expression is a Kea classification expression, kept as written. Kea's own parser checks it
// when the commit is checked, so a bad one is refused before anything changes.
var Expression = sample(schema.String(1024), "option[60].text == 'PXEClient'")

// OptionTypes are the data types a custom option can have, as Kea names them.
var OptionTypes = []string{"auto", "string", "binary", "empty", "boolean", "fqdn", "ipv4-address", "ipv6-address",
	"ipv6-prefix", "uint8", "uint16", "uint32", "int8", "int16", "int32", "tuple"}

// CheckOptionValue says whether a value fits a type. auto is Kea's own definition of a standard
// option, which Kea's parser checks.
func CheckOptionValue(typ string, array bool, value string, v6 bool) error {
	if typ == "auto" {
		return nil
	}
	if typ == "empty" {
		if value != "" {
			return errors.New("an empty option has no value")
		}
		return nil
	}
	if typ == "binary" {
		if _, err := ParseHex(value); err != nil {
			return errors.New("must be hex bytes, such as 01:02:0a or 01020a")
		}
		return nil
	}
	items := []string{value}
	if array {
		items = SplitList(value)
		if len(items) == 0 {
			return errors.New("an array needs at least one item")
		}
	}
	for _, it := range items {
		if err := checkScalar(typ, it); err != nil {
			return fmt.Errorf("%q: %v", it, err)
		}
	}
	_ = v6
	return nil
}

// SplitList splits a comma-separated value, trimming each item.
func SplitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func checkScalar(typ, s string) error {
	intRange := map[string][2]int64{"uint8": {0, 255}, "uint16": {0, 65535}, "uint32": {0, 4294967295},
		"int8": {-128, 127}, "int16": {-32768, 32767}, "int32": {-2147483648, 2147483647}}
	switch typ {
	case "string", "tuple":
		if s == "" || len(s) > 255 {
			return errors.New("must be 1 to 255 characters")
		}
		if strings.ContainsAny(s, ",") {
			return errors.New("can't hold a comma, which Kea reads as a separator: use binary")
		}
	case "boolean":
		if s != "true" && s != "false" {
			return errors.New("must be true or false")
		}
	case "fqdn":
		if _, err := Hostname.Normalize(s); err != nil {
			return err
		}
	case "ipv4-address":
		a, err := netip.ParseAddr(s)
		if err != nil || !a.Is4() {
			return errors.New("must be an IPv4 address")
		}
	case "ipv6-address":
		a, err := netip.ParseAddr(s)
		if err != nil || !a.Is6() || a.Zone() != "" {
			return errors.New("must be an IPv6 address")
		}
	case "ipv6-prefix":
		p, err := netip.ParsePrefix(s)
		if err != nil || !p.Addr().Is6() {
			return errors.New("must be an IPv6 prefix")
		}
	default:
		r, ok := intRange[typ]
		if !ok {
			return errors.New("unknown type")
		}
		n, err := ParseDecimal(s)
		if err != nil || n < r[0] || n > r[1] {
			return fmt.Errorf("must be a whole number from %d to %d", r[0], r[1])
		}
	}
	return nil
}

// StdOption is an option Kea defines itself.
type StdOption struct {
	Code int
	Name string
}

// Std4 are the DHCPv4 options Kea 3.0 defines in its dhcp4 space, by code. A custom option with
// one of these codes takes Kea's definition (type auto), as Kea refuses a second.
var Std4 = map[int]string{
	1: "subnet-mask", 2: "time-offset", 3: "routers", 4: "time-servers", 5: "name-servers", 6: "domain-name-servers",
	7: "log-servers", 8: "cookie-servers", 9: "lpr-servers", 10: "impress-servers", 11: "resource-location-servers",
	12: "host-name", 13: "boot-size", 14: "merit-dump", 15: "domain-name", 16: "swap-server", 17: "root-path",
	18: "extensions-path", 19: "ip-forwarding", 20: "non-local-source-routing", 21: "policy-filter",
	22: "max-dgram-reassembly", 23: "default-ip-ttl", 24: "path-mtu-aging-timeout", 25: "path-mtu-plateau-table",
	26: "interface-mtu", 27: "all-subnets-local", 28: "broadcast-address", 29: "perform-mask-discovery",
	30: "mask-supplier", 31: "router-discovery", 32: "router-solicitation-address", 33: "static-routes",
	34: "trailer-encapsulation", 35: "arp-cache-timeout", 36: "ieee802-3-encapsulation", 37: "default-tcp-ttl",
	38: "tcp-keepalive-interval", 39: "tcp-keepalive-garbage", 40: "nis-domain", 41: "nis-servers", 42: "ntp-servers",
	43: "vendor-encapsulated-options", 44: "netbios-name-servers", 45: "netbios-dd-server", 46: "netbios-node-type",
	47: "netbios-scope", 48: "font-servers", 49: "x-display-manager", 50: "dhcp-requested-address", 51: "dhcp-lease-time",
	52: "dhcp-option-overload", 53: "dhcp-message-type", 54: "dhcp-server-identifier", 55: "dhcp-parameter-request-list",
	56: "dhcp-message", 57: "dhcp-max-message-size", 58: "dhcp-renewal-time", 59: "dhcp-rebinding-time",
	60: "vendor-class-identifier", 61: "dhcp-client-identifier", 62: "nwip-domain-name", 63: "nwip-suboptions",
	64: "nisplus-domain-name", 65: "nisplus-servers", 66: "tftp-server-name", 67: "boot-file-name",
	68: "mobile-ip-home-agent", 69: "smtp-server", 70: "pop-server", 71: "nntp-server", 72: "www-server",
	73: "finger-server", 74: "irc-server", 75: "streettalk-server", 76: "streettalk-directory-assistance-server",
	77: "user-class", 78: "slp-directory-agent", 79: "slp-service-scope", 81: "fqdn", 82: "dhcp-agent-options",
	85: "nds-servers", 86: "nds-tree-name", 87: "nds-context", 88: "bcms-controller-names", 89: "bcms-controller-address",
	90: "authenticate", 91: "client-last-transaction-time", 92: "associated-ip", 93: "client-system",
	94: "client-ndi", 97: "uuid-guid", 98: "uap-servers", 99: "geoconf-civic", 100: "pcode", 101: "tcode",
	108: "v6-only-preferred", 112: "netinfo-server-address", 113: "netinfo-server-tag", 114: "v4-captive-portal",
	116: "auto-config", 117: "name-service-search", 118: "subnet-selection", 119: "domain-search",
	121: "classless-static-route", 124: "vivco-suboptions", 125: "vivso-suboptions", 136: "pana-agent",
	137: "v4-lost", 138: "capwap-ac-v4", 141: "sip-ua-cs-domains", 146: "rdnss-selection", 159: "v4-portparams",
	162: "v4-dnr", 212: "option-6rd", 213: "v4-access-domain", 220: "subnet-allocation", 221: "virtual-subnet-selection",
}

// Std6 are the DHCPv6 options Kea 3.0 defines in its dhcp6 space.
var Std6 = map[int]string{
	1: "clientid", 2: "serverid", 3: "ia-na", 4: "ia-ta", 5: "iaaddr", 6: "oro", 7: "preference", 8: "elapsed-time",
	9: "relay-msg", 11: "auth", 12: "unicast", 13: "status-code", 14: "rapid-commit", 15: "user-class",
	16: "vendor-class", 17: "vendor-opts", 18: "interface-id", 19: "reconf-msg", 20: "reconf-accept",
	21: "sip-server-dns", 22: "sip-server-addr", 23: "dns-servers", 24: "domain-search", 25: "ia-pd", 26: "iaprefix",
	27: "nis-servers", 28: "nisp-servers", 29: "nis-domain-name", 30: "nisp-domain-name", 31: "sntp-servers",
	32: "information-refresh-time", 33: "bcmcs-server-dns", 34: "bcmcs-server-addr", 36: "geoconf-civic",
	37: "remote-id", 38: "subscriber-id", 39: "client-fqdn", 40: "pana-agent", 41: "new-posix-timezone",
	42: "new-tzdb-timezone", 43: "ero", 44: "lq-query", 45: "client-data", 46: "cltt", 47: "lq-relay-data",
	48: "lq-client-link", 51: "v6-lost", 52: "capwap-ac-v6", 53: "relay-id", 56: "ntp-server",
	57: "v6-access-domain", 58: "sip-ua-cs-list", 59: "bootfile-url", 60: "bootfile-param", 61: "client-arch-type",
	62: "nii", 64: "aftr-name", 65: "erp-local-domain-name", 66: "rsoo", 67: "pd-exclude", 74: "rdnss-selection",
	79: "client-linklayer-addr", 80: "link-address", 82: "solmax-rt", 83: "inf-max-rt", 88: "dhcp4o6-server-addr",
	89: "s46-rule", 90: "s46-br", 91: "s46-dmr", 92: "s46-v4v6bind", 93: "s46-portparams", 94: "s46-cont-mape",
	95: "s46-cont-mapt", 96: "s46-cont-lw", 103: "v6-captive-portal", 143: "ipv6-address-andsf", 144: "v6-dnr",
	148: "addr-reg-enable",
}

// Reserved4 are DHCPv4 options the server sets itself from other settings or the protocol, which a
// custom option mustn't set: Kea refuses some, and the rest would fight a setting.
var Reserved4 = map[int]string{0: "pad", 50: "the protocol", 51: "lease-time", 52: "the protocol", 53: "the protocol",
	55: "the protocol", 58: "renew-time", 59: "rebind-time", 61: "the client", 82: "the relay", 255: "end"}

// Reserved6 are the DHCPv6 equivalents.
var Reserved6 = map[int]string{1: "the client", 2: "the server's DUID", 3: "the protocol", 4: "the protocol", 5: "the protocol",
	6: "the protocol", 8: "the protocol", 9: "the relay", 13: "the protocol", 14: "rapid-commit", 18: "the relay",
	25: "the protocol", 26: "the protocol"}

// ParseDecimal reads a whole number the way Kea does, as base 10 and nothing else: no
// prefix that changes the base (`010` is ten, not eight; `0x10` and `1_000` are refused), no plus
// sign and no leading zeros, so the number the check accepts and the one Kea reads are one.
func ParseDecimal(s string) (int64, error) {
	d := strings.TrimPrefix(s, "-")
	if d == "" || (d[0] == '0' && s != "0") || strings.Trim(d, "0123456789") != "" {
		return 0, fmt.Errorf("%q is not a plain decimal number", s)
	}
	return strconv.ParseInt(s, 10, 64)
}

// AgentIDKey is the bytes of a reservation's circuit or remote id as lower-case hex, the one form two
// spellings of the same bytes share: text, and 0x with hex, of the same bytes, are equal.
// A value that does not parse is returned as it is, so it matches nothing but itself.
func AgentIDKey(s string) string {
	b, err := ParseAgentID(s)
	if err != nil {
		return s
	}
	return hex.EncodeToString(b)
}

// CircuitFromSubOptions is the relay's circuit id, option 82 sub-option 1, as lower-case hex, read
// from the "sub-options" member of the relay-agent-info that Kea stores in a relayed lease's user
// context. That member is the one place Kea keeps it: the whole of option 82 as "0x" and upper-case
// hex, the sub-options as type, length and data one after another (checked on Kea 3.0 in the lab,
// 2026-11-22: there is no circuit-id member beside it). It is "" when the member has no sub-option 1
// or does not parse, and the lease then has no circuit id to match.
func CircuitFromSubOptions(s string) string {
	b, err := hex.DecodeString(strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(s), "0x"), "0X"))
	if err != nil {
		return ""
	}
	for len(b) >= 2 {
		n := int(b[1])
		if len(b) < 2+n {
			return ""
		}
		if b[0] == 1 {
			return hex.EncodeToString(b[2 : 2+n])
		}
		b = b[2+n:]
	}
	return ""
}

// LeaseAgentIDMatches says whether a reservation's id (as written) names the id of a lease, which is
// CircuitFromSubOptions' lower-case hex.
func LeaseAgentIDMatches(row, lease string) bool {
	if row == "" || lease == "" {
		return false
	}
	k := AgentIDKey(row)
	return k == lease
}
