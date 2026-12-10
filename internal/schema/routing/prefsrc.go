package routing

import (
	"errors"
	"net/netip"
	"regexp"
	"strings"

	"flintwall.org/flintwall/internal/schema"
)

var atPool = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]{0,14})@([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)$`)

// PrefSrc is a local address, in RFC 5952's form, or <interface>@<pool>: that interface's one
// address taken from that /ipv6/pool, which follows the pool with no commit (A-106).
var PrefSrc = schema.Canonical(80, func(s string) (string, error) {
	if strings.Contains(s, "@") {
		if !atPool.MatchString(s) {
			return "", errors.New("must be <interface>@<pool>, such as lo@isp")
		}
		return s, nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return "", errors.New("must be a local address with no zone, or <interface>@<pool>, such as 2001:db8::1 or lo@isp")
	}
	return a.Unmap().String(), nil
}).WithSample("2001:db8::1")

// SplitAtPool reads <interface>@<pool>.
func SplitAtPool(s string) (iface, pool string, ok bool) {
	m := atPool.FindStringSubmatch(s)
	if m == nil {
		return "", "", false
	}
	return m[1], m[2], true
}
