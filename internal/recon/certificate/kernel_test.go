package certificate

import (
	"context"
	"net/netip"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/certs"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/store"
)

// kernel is a fake of what the kernel has on each interface, changed while the test runs.
type kernel struct {
	mu sync.Mutex
	by map[string][]netip.Prefix
}

func (k *kernel) set(iface string, ps ...string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.by == nil {
		k.by = map[string][]netip.Prefix{}
	}
	k.by[iface] = nil
	for _, p := range ps {
		k.by[iface] = append(k.by[iface], netip.MustParsePrefix(p))
	}
}

func (k *kernel) look(iface string) []netip.Prefix {
	k.mu.Lock()
	defer k.mu.Unlock()
	return slices.Clone(k.by[iface])
}

func newKernelSub(t *testing.T, sec memSecrets, now *time.Time, k *kernel) *Subsystem {
	t.Helper()
	dir := t.TempDir()
	s, err := New(Options{Dir: dir, Secrets: sec, KeySource: store.KeyFile{Path: filepath.Join(dir, "master.key")},
		Now: func() time.Time { return *now }, KernelPrefixes: k.look})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func objects(t *testing.T, s *Subsystem, c *schema.Config) []string {
	t.Helper()
	var out []string
	for _, o := range apply(t, s, c) {
		out = append(out, o.Object)
	}
	return out
}

func mgmtChain(t *testing.T, s *Subsystem, c *schema.Config) []string {
	t.Helper()
	chain := layerCert(t, s, c, system.MgmtCertPath, schema.SingletonID)
	if len(chain) == 0 {
		return nil
	}
	return names(chain[0])
}

// A fresh install's config has the management zone and no /ip/address row: the port's address is
// the boot's (A-121). The CA waits while the kernel has no address either, and is made, with the
// management certificate, when it has one: IPv4, IPv6, or both. The management port's name is
// lan0 in these tests, and wan0 has an address the certificate must not carry.
func TestFreshInstallUsesKernelAddresses(t *testing.T) {
	cases := []struct {
		name    string
		kernel  []string
		names   []string
		permits []string
	}{
		{"IPv4 only", []string{"192.0.2.10/24"}, []string{"fw1", "192.0.2.10"}, []string{"192.0.2.0/24"}},
		{"IPv6 only", []string{"2001:db8:90::11/64"}, []string{"fw1", "2001:db8:90::11"}, []string{"2001:db8:90::/64"}},
		{"both families", []string{"192.0.2.10/24", "2001:db8:90::11/64"}, []string{"fw1", "192.0.2.10", "2001:db8:90::11"}, []string{"192.0.2.0/24", "2001:db8:90::/64"}},
		{"a private block is permitted whole", []string{"10.20.30.4/24"}, []string{"fw1", "10.20.30.4"}, []string{"10.0.0.0/8"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
			sec := memSecrets{}
			k := &kernel{}
			s := newKernelSub(t, sec, &now, k)
			c := config(t, sec, box()...)

			// Control: with nothing on the port yet, the box has no CA and no certificate.
			k.set("wan0", "198.51.100.7/24")
			if got := objects(t, s, c); len(got) != 0 {
				t.Fatalf("no management address anywhere, and the pass made %v", got)
			}
			if mgmtChain(t, s, c) != nil {
				t.Fatal("a certificate with no management address")
			}

			k.set("lan0", tc.kernel...)
			if got := objects(t, s, c); !slices.Equal(got, []string{"box CA", "certificate management"}) {
				t.Fatalf("with an address on the port: %v", got)
			}
			if again := objects(t, s, c); len(again) != 0 {
				t.Errorf("a second pass changed things: %v", again)
			}
			chain := layerCert(t, s, c, system.MgmtCertPath, schema.SingletonID)
			if len(chain) != 2 {
				t.Fatalf("the management chain: %v", chain)
			}
			got := names(chain[0])
			slices.Sort(got)
			want := slices.Clone(tc.names)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Errorf("names %v, want %v", got, want)
			}
			cons, ok := certs.ConstraintsOf(chain[1])
			if !ok {
				t.Fatal("the CA has no constraints")
			}
			var perm []string
			for _, p := range cons.Prefixes {
				perm = append(perm, p.String())
			}
			slices.Sort(perm)
			if !slices.Equal(perm, tc.permits) {
				t.Errorf("permitted %v, want %v", perm, tc.permits)
			}
			for _, a := range tc.names[1:] {
				if err := certs.Verify(chain, chain[1:], a, now); err != nil {
					t.Errorf("does not verify for %s: %v", a, err)
				}
			}
			if slices.Contains(names(chain[0]), "198.51.100.7") {
				t.Error("the WAN's address is in the management certificate")
			}
			// The status no longer says there is no CA.
			if st := s.caStatus(mustRow(t, c, system.CAPath)); st["differs-from-config"] == "there's no CA yet" {
				t.Error("the CA status still says there is no CA")
			}
		})
	}
}

func mustRow(t *testing.T, c *schema.Config, path string) schema.EffRow {
	t.Helper()
	e := &schema.Effective{Registry: mustReg(t), Config: c}
	return e.Rows(path)[0]
}

// A link-local address alone names nothing a certificate can be checked against, so a port with
// only that has no CA yet. This is what is not covered: such a box gets its CA once it has a
// global address in the config or the kernel. The control is the same port with a global address.
func TestLinkLocalOnlyMakesNoCA(t *testing.T) {
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	sec := memSecrets{}
	k := &kernel{}
	s := newKernelSub(t, sec, &now, k)
	c := config(t, sec, box()...)
	k.set("lan0", "fe80::1/64")
	if got := objects(t, s, c); len(got) != 0 {
		t.Fatalf("link-local only, and the pass made %v", got)
	}
	k.set("lan0", "fe80::1/64", "2001:db8:90::11/64")
	if got := objects(t, s, c); !slices.Equal(got, []string{"box CA", "certificate management"}) {
		t.Fatalf("control, with a global address: %v", got)
	}
	if got := mgmtChain(t, s, c); slices.Contains(got, "fe80::1") {
		t.Errorf("a link-local name in the certificate: %v", got)
	}
}

// An address of a zone that doesn't manage the box isn't used, and the config's addresses win
// over the kernel's when there are any (the kernel's are then not looked at).
func TestKernelAddressesOnlyWhenConfigHasNone(t *testing.T) {
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	sec := memSecrets{}
	k := &kernel{}
	s := newKernelSub(t, sec, &now, k)
	// Only wan0 (a zone with no management) has an address: nothing.
	k.set("wan0", "198.51.100.7/24")
	c := config(t, sec, box()...)
	if got := objects(t, s, c); len(got) != 0 {
		t.Fatalf("an address on a non-management port made %v", got)
	}
	// The config has an address on lan0: it is the one used, and the kernel's other one isn't.
	k.set("lan0", "192.0.2.77/24")
	c2 := config(t, sec, box("192.0.2.1/24")...)
	if got := objects(t, s, c2); !slices.Equal(got, []string{"box CA", "certificate management"}) {
		t.Fatalf("config address: %v", got)
	}
	got := mgmtChain(t, s, c2)
	if !slices.Contains(got, "192.0.2.1") || slices.Contains(got, "192.0.2.77") {
		t.Errorf("names %v: want the config's address and not the kernel's", got)
	}
	d := mustDesired(t, s, c2)
	if d.CA.FromKernel {
		t.Error("the kernel's addresses were marked used with the config having one")
	}
}

// The kernel changes under the config: the worker sees it within a tick and asks for a pass; the
// pass issues the certificate again under the same CA. A kernel that doesn't change asks for nothing.
func TestWorkerSeesKernelChange(t *testing.T) {
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	sec := memSecrets{}
	k := &kernel{}
	s := newKernelSub(t, sec, &now, k)
	var causes []string
	s.reconcile = func(cause string) { causes = append(causes, cause) }
	c := config(t, sec, box()...)

	// No address yet: the running state is the kernel's, with nothing in it.
	apply(t, s, c)
	s.pass(context.Background())
	if len(causes) != 0 {
		t.Fatalf("nothing changed and the worker asked for a pass: %v", causes)
	}
	// An address arrives, as from DHCP after the first pass.
	k.set("lan0", "10.20.30.4/24")
	s.pass(context.Background())
	if len(causes) != 1 {
		t.Fatalf("the address arrived and the worker asked %d times: %v", len(causes), causes)
	}
	if got := objects(t, s, c); !slices.Equal(got, []string{"box CA", "certificate management"}) {
		t.Fatalf("the pass: %v", got)
	}
	causes = nil
	s.pass(context.Background())
	if len(causes) != 0 {
		t.Errorf("the worker asked again with nothing new: %v", causes)
	}
	fp := certs.Fingerprint(layerCert(t, s, c, system.MgmtCertPath, schema.SingletonID)[1])
	// Renumbered within the CA's block: the certificate is issued again, the CA is not.
	k.set("lan0", "10.20.30.99/24")
	s.pass(context.Background())
	if len(causes) != 1 {
		t.Fatalf("renumbered and the worker asked %d times", len(causes))
	}
	ops := apply(t, s, c)
	if len(ops) != 1 || ops[0].Object != "certificate management" {
		t.Fatalf("renumbering: %v", ops)
	}
	chain := layerCert(t, s, c, system.MgmtCertPath, schema.SingletonID)
	if certs.Fingerprint(chain[1]) != fp {
		t.Error("the CA was made again for an address inside its block")
	}
	if got := names(chain[0]); !slices.Contains(got, "10.20.30.99") || slices.Contains(got, "10.20.30.4") {
		t.Errorf("names %v", got)
	}
}
