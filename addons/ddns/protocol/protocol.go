// Package protocol is the dynamic DNS addon's three ways of publishing an address (A-337): the
// dyndns2-style HTTP update, RFC 2136 UPDATE signed with TSIG, and a generic HTTP form that covers
// most providers' own APIs and a tunnel broker's endpoint without naming them. Each turns the
// server's answer into the engine's OK, Retry or Fatal.
package protocol

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"flintwall.org/flintwall/addons/ddns/engine"
)

// UserAgent identifies the client, which dyndns2 services ask for.
const UserAgent = "flintwall-ddns/0.1"

// Timeout is how long one request may take.
const Timeout = 30 * time.Second

// BoundClient is an HTTP client whose connections leave from local4 or local6, by the family of
// the address it reaches, so an update goes out the interface whose address it publishes (the
// audit's "Which way the update leaves"). An unset one leaves it to routing.
func BoundClient(local4, local6 netip.Addr) *http.Client {
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		var last error
		for _, ip := range ips {
			ip = ip.Unmap()
			d := net.Dialer{Timeout: Timeout}
			if l := local4; ip.Is4() && l.IsValid() {
				d.LocalAddr = &net.TCPAddr{IP: l.AsSlice()}
			} else if l := local6; ip.Is6() && l.IsValid() {
				d.LocalAddr = &net.TCPAddr{IP: l.AsSlice()}
			}
			c, err := d.DialContext(ctx, network, netip.AddrPortFrom(ip, mustPort(port)).String())
			if err == nil {
				return c, nil
			}
			last = err
		}
		if last == nil {
			last = fmt.Errorf("%s has no address", host)
		}
		return nil, last
	}
	return &http.Client{Timeout: Timeout, Transport: &http.Transport{DialContext: dial, TLSHandshakeTimeout: 10 * time.Second, ForceAttemptHTTP2: true},
		// A redirect could take the credentials somewhere else.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func mustPort(p string) uint16 {
	var n uint16
	fmt.Sscan(p, &n)
	return n
}

// checkURL refuses a URL that isn't HTTPS unless plain HTTP is allowed, as credentials go with it.
func checkURL(raw string, allowHTTP bool) error {
	switch {
	case strings.HasPrefix(raw, "https://"):
		return nil
	case strings.HasPrefix(raw, "http://") && allowHTTP:
		return nil
	case strings.HasPrefix(raw, "http://"):
		return errors.New("the URL is plain HTTP, which would send the credentials in the clear: use https, or allow-plain-http")
	}
	return fmt.Errorf("%q isn't an http or https URL", raw)
}

func readBody(resp *http.Response) string {
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return strings.TrimSpace(string(b))
}

// firstLine is a body's first line, cut short for status.
func firstLine(s string) string {
	s, _, _ = strings.Cut(s, "\n")
	s = strings.TrimSpace(s)
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// joined is a family's addresses, comma separated.
func joined(a []netip.Addr) string {
	var s []string
	for _, x := range a {
		s = append(s, x.String())
	}
	return strings.Join(s, ",")
}

func retry(format string, a ...any) engine.Result {
	return engine.Result{Outcome: engine.Retry, Message: fmt.Sprintf(format, a...)}
}

func fatal(format string, a ...any) engine.Result {
	return engine.Result{Outcome: engine.Fatal, Message: fmt.Sprintf(format, a...)}
}

// cause is an error without the request URL a *url.Error quotes: a template can put a secret in the
// URL (a token in the query), and Go redacts only userinfo.
func cause(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		return ue.Err.Error()
	}
	return err.Error()
}

// scrub removes each secret, and its escaped forms, from a message that may carry it: an error that
// quotes a URL, or a server that echoes the request.
func scrub(msg string, secrets ...string) string {
	for _, s := range secrets {
		if s == "" {
			continue
		}
		j, _ := json.Marshal(s)
		for _, form := range []string{s, url.QueryEscape(s), url.PathEscape(s), string(j[1 : len(j)-1])} {
			msg = strings.ReplaceAll(msg, form, "***")
		}
	}
	return msg
}
