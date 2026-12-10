package dhcp

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	dschema "flintwall.org/flintwall/internal/schema/dhcp"
	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/wan"
	"flintwall.org/flintwall/internal/wan/hook"
)

// ctlRecorder is a dhcpcd that records the control commands it is given.
type ctlRecorder struct {
	Proc
	down  bool
	flags []string
	// onControl, when set, is what the server does once the command is sent.
	onControl func(flag string)
}

func (p *ctlRecorder) Running(string) (int, bool) { return 42, !p.down }
func (p *ctlRecorder) Quiet(string)               {}
func (p *ctlRecorder) HasIface(string) bool       { return true }
func (p *ctlRecorder) LeaseFile(string, int) []byte {
	return nil
}
func (p *ctlRecorder) Control(_ context.Context, fam int, iface, flag string) error {
	p.flags = append(p.flags, flag)
	if p.onControl != nil {
		p.onControl(flag)
	}
	return nil
}

func renewRig(t *testing.T, log *slog.Logger) (*Subsystem, *ctlRecorder) {
	t.Helper()
	dir, err := store.OpenDir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	rt := wan.New(effective(t, nil).Registry, log, time.Now)
	c, err := NewClients(rt, dir, log)
	if err != nil {
		t.Fatal(err)
	}
	p := &ctlRecorder{}
	return &Subsystem{proc: p, Clients: c, rt: rt}, p
}

func clientRow(t *testing.T, path string) *schema.EffRow {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	v, err := reg.Object(path).Field("interface").Type.Normalize("wan0")
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	b.Put(path, schema.NewRow("c1", "").With("interface", v))
	e := &schema.Effective{Registry: reg, Config: b.Done()}
	r, ok := e.Row(path, "c1")
	if !ok {
		t.Fatal("no row")
	}
	return &r
}

// A-5380: Renew on a client holding a lease is dhcpcd -N (RENEWING: a
// unicast REQUEST with ciaddr to the lease's server; DHCPv6 Renew with the server's DUID), not -n,
// which reboots the interface and on a real line sent a REQUEST no server could agree to. Both
// families. Controls: a client with no lease is asked to start over (-n), Release is still -k, and a
// client whose dhcpcd isn't running gets no command at all (dhcpcd would start one of its own).
func TestRenewRenewsTheLeaseHeld(t *testing.T) {
	shortRenewWait(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, c := range []struct {
		fam  int
		path string
		bind map[string]string
		want string // what the result must name
	}{
		{4, dschema.DHCP4ClientPath, map[string]string{"reason": "BOUND", "protocol": "dhcp", "new_ip_address": "192.0.2.100", "new_subnet_cidr": "24",
			"new_routers": "192.0.2.1", "new_dhcp_server_identifier": "192.0.2.2", "new_dhcp_lease_time": "3600"}, "lease of 192.0.2.100"},
		{6, dschema.DHCP6ClientPath, reply6("2001:db8:ff::5", "2001:db8:100::", 56), "DHCPv6 lease"},
	} {
		s, p := renewRig(t, log)
		row := clientRow(t, c.path)

		// Control: no lease yet, so there is nothing for -N to renew; Renew starts over.
		if _, err := s.Action(context.Background(), c.path, "renew", row, "", nil); err != nil {
			t.Fatalf("family %d, no lease: %v", c.fam, err)
		}
		if strings.Join(p.flags, " ") != dhcpcdRebind {
			t.Errorf("family %d, no lease: sent %q, want %q", c.fam, p.flags, dhcpcdRebind)
		}

		// The lease is bound: Renew renews it.
		s.Clients.Hook(hook.Message{Owner: Key("wan0", c.fam), Env: c.bind})
		if cl, _ := s.Clients.Snapshot(Key("wan0", c.fam)); cl.L4 == nil && cl.L6 == nil {
			t.Fatalf("family %d: no lease was bound", c.fam)
		}
		p.flags = nil
		out, err := s.Action(context.Background(), c.path, "renew", row, "", nil)
		if err != nil {
			t.Fatalf("family %d: %v", c.fam, err)
		}
		if strings.Join(p.flags, " ") != "-N" {
			t.Errorf("family %d, lease held: sent %q, want -N (renew), never -n (rebind)", c.fam, p.flags)
		}
		if r, _ := out["result"].(string); !strings.Contains(r, c.want) {
			t.Errorf("family %d: result %q does not name %q", c.fam, r, c.want)
		}

		// Control: Release is untouched.
		p.flags = nil
		if _, err := s.Action(context.Background(), c.path, "release", row, "", nil); err != nil {
			t.Fatalf("family %d, release: %v", c.fam, err)
		}
		if strings.Join(p.flags, " ") != "-k" {
			t.Errorf("family %d, release: sent %q, want -k", c.fam, p.flags)
		}

		// Not running: refused, and nothing is sent.
		p.flags, p.down = nil, true
		if _, err := s.Action(context.Background(), c.path, "renew", row, "", nil); err == nil || !strings.Contains(err.Error(), "no DHCP client is running on wan0") {
			t.Errorf("family %d, not running: %v", c.fam, err)
		}
		if len(p.flags) != 0 {
			t.Errorf("family %d, not running: sent %q, want nothing", c.fam, p.flags)
		}
	}
}

// A-5380: dhcpcd runs the NAK hook after moving the lease to old_*, so
// lease-nak named server="". It names the server: what dhcpcd gives, else the dropped lease's.
// The control is a NAK whose new_ server id is set, which wins.
func TestNAKNamesTheServer(t *testing.T) {
	for _, c := range []struct {
		name string
		env  map[string]string
		want string
	}{
		{"dhcpcd's NAK environment (old_ only)", map[string]string{"reason": "NAK", "old_dhcp_server_identifier": "192.0.2.3"}, `server=192.0.2.3`},
		{"nothing in the environment: the held lease's server", map[string]string{"reason": "NAK"}, `server=192.0.2.2`},
		{"a new_ server id (control)", map[string]string{"reason": "NAK", "new_dhcp_server_identifier": "192.0.2.4", "old_dhcp_server_identifier": "192.0.2.3"}, `server=192.0.2.4`},
	} {
		t.Run(c.name, func(t *testing.T) {
			var buf bytes.Buffer
			s, _ := renewRig(t, slog.New(slog.NewTextHandler(&buf, nil)))
			s.Clients.Hook(hook.Message{Owner: Key("wan0", 4), Env: map[string]string{"reason": "BOUND", "protocol": "dhcp", "new_ip_address": "192.0.2.100",
				"new_subnet_cidr": "24", "new_dhcp_server_identifier": "192.0.2.2", "new_dhcp_lease_time": "3600"}})
			s.Clients.Hook(hook.Message{Owner: Key("wan0", 4), Env: c.env})
			var line string
			for _, l := range strings.Split(buf.String(), "\n") {
				if strings.Contains(l, "lease-nak") {
					line = l
				}
			}
			if line == "" {
				t.Fatalf("no lease-nak logged:\n%s", buf.String())
			}
			if !strings.Contains(line, c.want) || strings.Contains(line, `server=""`) {
				t.Errorf("lease-nak %q, want %s", line, c.want)
			}
			if cl, _ := s.Clients.Snapshot(Key("wan0", 4)); cl.L4 != nil || cl.Status != "searching" {
				t.Errorf("after the NAK the lease is %v, status %q", cl.L4, cl.Status)
			}
		})
	}
}
