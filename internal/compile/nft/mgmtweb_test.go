package nft

import (
	"strings"
	"testing"

	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// mgmtLines is the compiled management rows for one service.
func mgmtLines(text, svc string) []string {
	var out []string
	for _, l := range strings.Split(text, "\n") {
		if strings.Contains(l, "management:"+svc) {
			out = append(out, strings.TrimSpace(l))
		}
	}
	return out
}

func webRows(svc string, extra ...map[string][]map[string]any) map[string][]map[string]any {
	rows := map[string][]map[string]any{
		fw.ZonePath:  {{"name": "MGMT", "interfaces": []string{"eth0"}, "management": []string{svc}}},
		fw.AliasPath: {{"name": "admins", "type": "network", "entries": []string{"203.0.113.0/24"}}, {"name": "nobody", "type": "network"}},
	}
	for _, e := range extra {
		for k, v := range e {
			rows[k] = v
		}
	}
	return rows
}

// The management row for web and api follows the service's real port and state (F1): a zone naming
// a service opens that service's port and no other. Each denial has the port that should be open
// beside it, so a row that opens nothing at all fails too.
func TestWebManagementFollowsItsService(t *testing.T) {
	const web, api = "/system/service/web", "/system/service/api"
	cases := []struct {
		what   string
		svc    string
		svcRow map[string]any
		want   []string // every management line must contain one of these, and each must be seen
		not    []string // no management line contains any of these
		none   bool
	}{
		{"web default is 443 alone", "web", nil, []string{"tcp dport 443 "}, []string{"dport 80", "{ 80", "dport { 443"}, false},
		{"web on 8443 leaves 443 closed", "web", map[string]any{"port": 8443}, []string{"tcp dport 8443 "}, []string{"dport 443", "dport 80"}, false},
		{"redirect off keeps 80 closed", "web", map[string]any{"http-redirect": false, "http-port": 8080}, []string{"tcp dport 443 "}, []string{"8080", "dport 80"}, false},
		{"redirect on opens its port", "web", map[string]any{"http-redirect": true}, []string{"tcp dport { 80, 443 } "}, nil, false},
		{"redirect on, another port", "web", map[string]any{"http-redirect": true, "http-port": 8080, "port": 8443}, []string{"tcp dport { 8080, 8443 } "}, []string{"dport 443", "dport { 80,"}, false},
		{"web disabled has no row", "web", map[string]any{"disabled": true}, nil, nil, true},
		{"api disabled by default has no row", "api", nil, nil, nil, true},
		{"api enabled on its port", "api", map[string]any{"disabled": false, "port": 8444, "force": true}, []string{"tcp dport 8444 "}, []string{"dport 443", "dport 80"}, false},
		{"api enabled default port", "api", map[string]any{"disabled": false, "force": true}, []string{"tcp dport 443 "}, []string{"dport 80"}, false},
	}
	for _, c := range cases {
		extra := map[string][]map[string]any{}
		if c.svcRow != nil {
			p := web
			if c.svc == "api" {
				p = api
			}
			extra[p] = []map[string]any{c.svcRow}
		}
		lines := mgmtLines(compile(t, webRows(c.svc, extra)).Text(), c.svc)
		if c.none {
			if len(lines) != 0 {
				t.Errorf("%s: rows for a service that is off:\n%s", c.what, strings.Join(lines, "\n"))
			}
			continue
		}
		if len(lines) == 0 {
			t.Errorf("%s: no row at all", c.what)
		}
		for _, w := range c.want {
			seen := false
			for _, l := range lines {
				seen = seen || strings.Contains(l, w)
			}
			if !seen {
				t.Errorf("%s: no %q in\n%s", c.what, w, strings.Join(lines, "\n"))
			}
		}
		for _, l := range lines {
			for _, n := range c.not {
				if strings.Contains(l, n) {
					t.Errorf("%s: %q in %s", c.what, n, l)
				}
			}
		}
	}
	// A zone that does not name web gets nothing for it, with a zone that does as the control.
	other := compile(t, webRows("ssh")).Text()
	if l := mgmtLines(other, "web"); len(l) != 0 {
		t.Errorf("a zone naming ssh only got web rows: %v", l)
	}
	if l := mgmtLines(other, "ssh"); len(l) == 0 {
		t.Error("control: ssh row missing")
	}
}

// allowed-from narrows web and api as it does ssh: by family, an IPv4-mapped prefix as IPv4, an alias
// by its own sets, and an alias with nothing in it lets nobody in. Whole zone when empty.
func TestWebManagementFollowsAllowedFrom(t *testing.T) {
	const web = "/system/service/web"
	with := func(items ...any) map[string][]map[string]any {
		return webRows("web", map[string][]map[string]any{web: {{"allowed-from": items}}})
	}
	whole := mgmtLines(compile(t, webRows("web")).Text(), "web")
	if len(whole) == 0 || strings.Contains(strings.Join(whole, "\n"), "saddr") {
		t.Fatalf("control: with nothing set the row is the whole zone:\n%s", strings.Join(whole, "\n"))
	}
	lines := mgmtLines(compile(t, with("192.0.2.0/24", "::ffff:198.51.100.0/120", "2001:db8::/32", "admins")).Text(), "web")
	for _, want := range []string{"ip saddr { 192.0.2.0/24, 198.51.100.0/24 } tcp dport 443 ", "ip6 saddr { 2001:db8::/32 } tcp dport 443 ",
		"ip saddr @l_admins_v4 tcp dport 443 ", "ip6 saddr @l_admins_v6 tcp dport 443 "} {
		found := false
		for _, l := range lines {
			found = found || strings.Contains(l, want)
		}
		if !found {
			t.Errorf("no %q in\n%s", want, strings.Join(lines, "\n"))
		}
	}
	for _, l := range lines {
		if !strings.Contains(l, "saddr") {
			t.Errorf("a row for the whole zone though allowed-from narrows it: %s", l)
		}
	}
	// IPv6 only: no IPv4 row. IPv4 only: no IPv6 row.
	for fam, c := range map[string]struct{ item, bad string }{"v6": {"2001:db8:1::/48", "ip saddr"}, "v4": {"192.0.2.0/24", "ip6 saddr"}} {
		for _, l := range mgmtLines(compile(t, with(c.item)).Text(), "web") {
			if strings.Contains(l, c.bad) || !strings.Contains(l, "saddr") {
				t.Errorf("%s only: %s", fam, l)
			}
		}
	}
	// An alias with no data yet lets nobody in; the same web row with a non-empty alias is the control.
	empty := compile(t, with("nobody")).Text()
	for _, l := range mgmtLines(empty, "web") {
		if !strings.Contains(l, "saddr @l_nobody_v") {
			t.Errorf("a row for an empty alias that is not the alias's own set: %s", l)
		}
	}
	for _, l := range strings.Split(empty, "\n") {
		if strings.Contains(l, "l_nobody_v") && strings.Contains(l, "elements") {
			t.Errorf("the empty alias has elements: %s", l)
		}
	}
	if l := mgmtLines(compile(t, with("admins")).Text(), "web"); len(l) == 0 {
		t.Error("control: a populated alias gave no row")
	}
}
