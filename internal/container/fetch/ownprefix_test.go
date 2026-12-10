package fetch

import (
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

// A-4067: a registry's redirect to an address is checked against the box's own networks, and while
// those can't be read it is refused (fail closed), where a failed read used to be no networks. Both
// families. Controls: with the networks read, a far address is followed and one inside a network of the
// box's (an IPv4 /24 as the kernel gives it, and an IPv6 /64) is refused.
func TestARedirectIsRefusedWhileTheBoxsOwnNetworksCantBeRead(t *testing.T) {
	saved := ownPrefixes
	t.Cleanup(func() { ownPrefixes = saved })
	c, err := Client(RegistryArgs{Host: "registry.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	check := func(to string) error {
		u, _ := url.Parse(to)
		return c.HTTP.CheckRedirect(&http.Request{URL: u}, []*http.Request{{}})
	}
	ownPrefixes = func() ([]netip.Prefix, error) { return nil, errors.New("netlink: interrupted") }
	for _, to := range []string{"https://203.0.113.9/v2/", "https://[2001:db8:ffff::9]/v2/"} {
		if err := check(to); err == nil || !strings.Contains(err.Error(), "interrupted") {
			t.Errorf("a redirect to %s with the box's networks unreadable: %v", to, err)
		}
	}
	ownPrefixes = func() ([]netip.Prefix, error) {
		return []netip.Prefix{netip.MustParsePrefix("198.51.100.7/24"), netip.MustParsePrefix("2001:db8:7::1/64")}, nil
	}
	for to, refused := range map[string]bool{
		"https://203.0.113.9/v2/": false, "https://[2001:db8:ffff::9]/v2/": false,
		"https://198.51.100.20/v2/": true, "https://[2001:db8:7::20]/v2/": true,
	} {
		if err := check(to); (err != nil) != refused {
			t.Errorf("a redirect to %s: %v, want refused %v", to, err, refused)
		}
	}
}
