package protocol

import (
	"context"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"flintwall.org/flintwall/addons/ddns/engine"
)

// DynDNS2 is the dyndns2-style update: GET <url>?hostname=<name>&myip=<addresses>, with basic auth,
// answered by a code. The protocol has no RFC; the codes are the ones its services document.
type DynDNS2 struct {
	URL                string
	Username, Password string
	// MyIP is how addresses go: first (one address, the first IPv4, else the first IPv6), comma
	// (every address, comma separated, which some services take), or separate (the first IPv4 in
	// myip and the first IPv6 in myipv6). What isn't sent is reported as dropped.
	MyIP      string
	AllowHTTP bool
	// Client, when set, replaces the bound client, for tests.
	Client *http.Client
}

// Codes are the dyndns2 answers and what each means. good and nochg are taken; 911 and dnserr are
// the service's trouble, so back off; the rest refuse this record, and sending again would only get
// it blocked as abuse.
var Codes = map[string]engine.Outcome{
	"good": engine.OK, "nochg": engine.OK,
	"911": engine.Retry, "dnserr": engine.Retry,
	"badauth": engine.Fatal, "nohost": engine.Fatal, "notfqdn": engine.Fatal, "abuse": engine.Fatal, "badagent": engine.Fatal,
	"!donator": engine.Fatal, "numhost": engine.Fatal, "!yours": engine.Fatal, "badsys": engine.Fatal,
}

// Query is the update's query and what it leaves out.
func (d DynDNS2) Query(u engine.Update) (url.Values, []netip.Addr) {
	q := url.Values{"hostname": {u.Hostname}}
	var dropped []netip.Addr
	switch d.MyIP {
	case "comma":
		all := append(append([]netip.Addr{}, u.V4...), u.V6...)
		q.Set("myip", joined(all))
	case "separate":
		if len(u.V4) > 0 {
			q.Set("myip", u.V4[0].String())
			dropped = append(dropped, u.V4[1:]...)
		}
		if len(u.V6) > 0 {
			q.Set("myipv6", u.V6[0].String())
			dropped = append(dropped, u.V6[1:]...)
		}
	default:
		all := append(append([]netip.Addr{}, u.V4...), u.V6...)
		if len(all) > 0 {
			q.Set("myip", all[0].String())
			dropped = all[1:]
		}
	}
	return q, dropped
}

// Send sends one update.
func (d DynDNS2) Send(ctx context.Context, u engine.Update) engine.Result {
	if err := checkURL(d.URL, d.AllowHTTP); err != nil {
		return fatal("%v", err)
	}
	base, err := url.Parse(d.URL)
	if err != nil {
		return fatal("the URL: %s", cause(err))
	}
	q, dropped := d.Query(u)
	if q.Get("myip") == "" && q.Get("myipv6") == "" {
		return fatal("nothing to send: dyndns2 can't remove an address")
	}
	if base.RawQuery != "" {
		for k, v := range base.Query() {
			if q.Get(k) == "" {
				q[k] = v
			}
		}
	}
	base.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base.String(), nil)
	if err != nil {
		return fatal("%v", err)
	}
	req.Header.Set("User-Agent", UserAgent)
	if d.Username != "" || d.Password != "" {
		req.SetBasicAuth(d.Username, d.Password)
	}
	c := d.Client
	if c == nil {
		c = BoundClient(u.Local4, u.Local6)
	}
	resp, err := c.Do(req)
	if err != nil {
		return retry("no answer: %s", cause(err))
	}
	defer resp.Body.Close()
	body := readBody(resp)
	r := classifyDynDNS2(resp.StatusCode, body)
	if r.Outcome == engine.OK {
		r.Dropped = dropped
	}
	return r
}

func classifyDynDNS2(status int, body string) engine.Result {
	line := firstLine(body)
	code, _, _ := strings.Cut(line, " ")
	if o, ok := Codes[code]; ok {
		if o == engine.OK && (status < 200 || status > 299) {
			return retry("HTTP %d with %q", status, line)
		}
		return engine.Result{Outcome: o, Message: line}
	}
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return fatal("badauth (HTTP %d)", status)
	case status == http.StatusNotFound:
		return fatal("HTTP 404: is the URL the service's update URL?")
	}
	if line == "" {
		line = "an empty answer"
	}
	return retry("HTTP %d, an answer that isn't a dyndns2 code: %q", status, line)
}
