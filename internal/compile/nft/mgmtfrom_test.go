package nft

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// The ssh management row follows allowed-from as sshd's Match does (A-185): its prefixes by family,
// an IPv4-mapped one as IPv4, and an alias by its own sets, beside the zone's source alias. With
// none set, the row is the whole zone, which is the control.
func TestSSHManagementFollowsAllowedFrom(t *testing.T) {
	rows := map[string][]map[string]any{
		fw.ZonePath:  {{"name": "MGMT", "interfaces": []string{"eth0"}, "management": []string{"ssh"}}},
		fw.AliasPath: {{"name": "admins", "type": "network", "entries": []string{"203.0.113.0/24"}}},
	}
	whole := compile(t, rows).Text()
	if !strings.Contains(whole, "\" tcp dport 22 ") && !strings.Contains(whole, " tcp dport 22 counter") && !strings.Contains(whole, "tcp dport 22 ") {
		t.Fatalf("no ssh row with nothing set:\n%s", whole)
	}
	if strings.Contains(whole, "saddr") && strings.Contains(whole, "@l_admins") {
		t.Fatalf("an alias's set with nothing naming it:\n%s", whole)
	}
	from := func(items ...any) func(*Input) {
		return func(in *Input) {
			v, err := in.E.Registry.Object("/system/service/ssh").Field("allowed-from").Type.Normalize(items)
			if err != nil {
				t.Fatal(err)
			}
			b := in.E.Config.Edit()
			b.Put("/system/service/ssh", schema.NewRow(schema.SingletonID, "").With("allowed-from", v))
			in.E.Config = b.Done()
		}
	}
	text := compile(t, rows, from("192.0.2.0/24", "::ffff:198.51.100.0/120", "2001:db8::/32", "admins")).Text()
	var mgmt []string
	for _, l := range strings.Split(text, "\n") {
		if strings.Contains(l, "management:ssh") {
			mgmt = append(mgmt, strings.TrimSpace(l))
		}
	}
	for _, want := range []string{"ip saddr { 192.0.2.0/24, 198.51.100.0/24 } tcp dport 22 ", "ip6 saddr { 2001:db8::/32 } tcp dport 22 ",
		"ip saddr @l_admins_v4 tcp dport 22 ", "ip6 saddr @l_admins_v6 tcp dport 22 "} {
		found := false
		for _, l := range mgmt {
			found = found || strings.Contains(l, want)
		}
		if !found {
			t.Errorf("no %q in the ssh rows:\n%s", want, strings.Join(mgmt, "\n"))
		}
	}
	for _, l := range mgmt {
		if !strings.Contains(l, "saddr") {
			t.Errorf("a row letting the whole zone in, though allowed-from narrows it: %s", l)
		}
	}
	if len(mgmt) != 4 {
		t.Errorf("%d ssh rows, want 4:\n%s", len(mgmt), strings.Join(mgmt, "\n"))
	}
	// Only IPv4 in allowed-from: no row for IPv6 at all, as sshd refuses every IPv6 source.
	v4only := compile(t, rows, from("192.0.2.0/24")).Text()
	for _, l := range strings.Split(v4only, "\n") {
		if strings.Contains(l, "management:ssh") && !strings.Contains(l, "ip saddr { 192.0.2.0/24 }") {
			t.Errorf("an IPv4-only allowed-from left: %s", l)
		}
	}
}
