package cli

import (
	"net/url"
	"testing"
)

// A-817: print where on /firewall/connection gives the view the terms it can test itself, so a big
// table answers what matches; only terms that must hold for the whole expression go, as the view's
// filter must never be stricter than where's. Both families' addresses; the controls are a view that
// takes none, and terms under or and not.
func TestViewQueryTakesOnlyWhatMustHold(t *testing.T) {
	for _, c := range []struct {
		path, where string
		want        url.Values
	}{
		{"/firewall/connection", "dst-port=5201", url.Values{"dst-port": {"5201"}}},
		{"/firewall/connection", "src-address=192.0.2.10 protocol=tcp", url.Values{"src-address": {"192.0.2.10"}, "protocol": {"tcp"}}},
		{"/firewall/connection", "src-address=2001:db8:a::10 and dst-port=443", url.Values{"src-address": {"2001:db8:a::10"}, "dst-port": {"443"}}},
		{"/firewall/connection", "dst-port=443 or dst-port=80", nil},
		{"/firewall/connection", "not dst-port=443", nil},
		{"/firewall/connection", "dst-port!=443", nil},
		{"/firewall/connection", "dst-port>1024", nil},
		{"/firewall/connection", "assured=yes", url.Values{"assured": {"yes"}}},
		{"/firewall/connection", "assured=1", nil},
		{"/firewall/connection", "orig-bytes=0", nil},
		{"/firewall/rule", "dst-port=443", nil},
	} {
		e, err := ParseWhere(splitWords(c.where))
		if err != nil {
			t.Fatalf("%s: %v", c.where, err)
		}
		got := viewQuery(c.path, e)
		want := ""
		if c.want != nil {
			want = "?" + c.want.Encode()
		}
		if got != want {
			t.Errorf("%s %s: query %q, want %q", c.path, c.where, got, want)
		}
	}
}

func splitWords(s string) []string {
	var out []string
	w := ""
	for _, r := range s {
		if r == ' ' {
			if w != "" {
				out = append(out, w)
			}
			w = ""
			continue
		}
		w += string(r)
	}
	if w != "" {
		out = append(out, w)
	}
	return out
}
