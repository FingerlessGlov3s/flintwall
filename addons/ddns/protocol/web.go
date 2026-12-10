package protocol

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// AskAddress asks a check URL, over one family and from local when it's set, what address the
// request came from: the web source, for a WAN behind another NAT. The answer is the first address
// of that family in the body, which covers a bare address, "Current IP Address: <ip>" pages and
// JSON alike.
func AskAddress(ctx context.Context, rawURL string, local netip.Addr, ipv6 bool) (netip.Addr, error) {
	// A check URL carries no credentials, so plain HTTP is allowed.
	if err := checkURL(rawURL, true); err != nil {
		return netip.Addr{}, err
	}
	network := "tcp4"
	if ipv6 {
		network = "tcp6"
	}
	d := net.Dialer{Timeout: Timeout}
	if local.IsValid() {
		d.LocalAddr = &net.TCPAddr{IP: local.AsSlice()}
	}
	c := &http.Client{Timeout: Timeout, Transport: &http.Transport{TLSHandshakeTimeout: 10 * time.Second,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) { return d.DialContext(ctx, network, addr) }},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return netip.Addr{}, err
	}
	req.Header.Set("User-Agent", UserAgent)
	resp, err := c.Do(req)
	if err != nil {
		return netip.Addr{}, err
	}
	defer resp.Body.Close()
	body := readBody(resp)
	if resp.StatusCode != http.StatusOK {
		return netip.Addr{}, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if a, ok := FindAddress(body, ipv6); ok {
		return a, nil
	}
	return netip.Addr{}, fmt.Errorf("no %s address in the answer %q", map[bool]string{false: "IPv4", true: "IPv6"}[ipv6], firstLine(body))
}

// FindAddress is the first address of a family in a text, with anything but the address's own
// characters around it.
func FindAddress(body string, ipv6 bool) (netip.Addr, bool) {
	tokens := strings.FieldsFunc(body, func(r rune) bool {
		return !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F' || r == '.' || r == ':')
	})
	for _, t := range tokens {
		a, err := netip.ParseAddr(t)
		for _, trimmed := range []string{strings.TrimRight(t, "."), strings.Trim(t, ".:")} {
			if err != nil {
				// A sentence's full stop or a label's colon beside it.
				a, err = netip.ParseAddr(trimmed)
			}
		}
		if err != nil || a.Is4In6() || a.Is6() != ipv6 {
			continue
		}
		return a, true
	}
	return netip.Addr{}, false
}
