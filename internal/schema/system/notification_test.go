package system_test

import (
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema/system"
)

func notif(f map[string]any) row {
	base := map[string]any{"name": "ops", "server": "mail.example.net", "from": "box@example.net", "to": []any{"ops@example.net"}}
	for k, v := range f {
		base[k] = v
	}
	return row{system.NotificationPath, "01J00000000000000000000001", base}
}

// A-1504: the destination's own rules. Each has its control in the first case, a destination with none of the
// faults, which raises nothing.
func TestNotificationRules(t *testing.T) {
	for code, n := range codes(t, notif(nil)) {
		if strings.Contains(code, "NOTIFY") && n != 0 {
			t.Fatalf("control: %s %d", code, n)
		}
	}
	cases := []struct {
		what string
		f    map[string]any
		code string
		want int
	}{
		{"cleartext", map[string]any{"security": "none"}, "W-NOTIFY-1", 1},
		{"starttls is not cleartext", map[string]any{"security": "starttls"}, "W-NOTIFY-1", 0},
		{"tls is not cleartext", map[string]any{"security": "tls"}, "W-NOTIFY-1", 0},
		{"a source that raises nothing", map[string]any{"sources": []any{"disk", "nonsense"}}, "E-NOTIFY-3", 1},
		{"real sources", map[string]any{"sources": []any{"disk", "clock", "health"}}, "E-NOTIFY-3", 0},
		{"an IPv4 source to an IPv6 server", map[string]any{"server": "2001:db8::25", "src-address": "192.0.2.1"}, "E-NOTIFY-2", 1},
		{"an IPv6 source to an IPv4 server", map[string]any{"server": "192.0.2.25", "src-address": "2001:db8::1"}, "E-NOTIFY-2", 1},
		{"matching IPv6", map[string]any{"server": "2001:db8::25", "src-address": "2001:db8::1"}, "E-NOTIFY-2", 0},
		{"matching IPv4", map[string]any{"server": "192.0.2.25", "src-address": "192.0.2.1"}, "E-NOTIFY-2", 0},
		{"a name server takes either", map[string]any{"server": "mail.example.net", "src-address": "2001:db8::1"}, "E-NOTIFY-2", 0},
		{"a user and no password", map[string]any{"user": "box"}, "N-NOTIFY-1", 1},
	}
	for _, c := range cases {
		if got := codes(t, notif(c.f))[c.code]; got != c.want {
			t.Errorf("%s: %d %s, want %d", c.what, got, c.code, c.want)
		}
	}
}

func TestNotificationAddressesMustBeAddresses(t *testing.T) {
	for _, bad := range []any{"not an address", "Ops <ops@example.net>", "ops@example.net\nBcc: x@example.net", "ops"} {
		reg := lintRegistry(t)
		o := reg.Object(system.NotificationPath)
		if _, err := o.Field("from").Type.Normalize(bad); err == nil {
			t.Errorf("from %q accepted", bad)
		}
	}
	reg := lintRegistry(t)
	o := reg.Object(system.NotificationPath)
	if v, err := o.Field("from").Type.Normalize("box@example.net"); err != nil || v.Str() != "box@example.net" {
		t.Errorf("a plain address: %v %v", v, err)
	}
}

func lintRegistry(t *testing.T) *schema.Registry {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	return reg
}
