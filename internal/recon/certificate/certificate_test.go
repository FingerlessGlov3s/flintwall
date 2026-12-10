package certificate

import (
	"context"
	"crypto/x509"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/certs"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/ipfam"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/store"
)

type memSecrets map[string][]byte

func (m memSecrets) Put(p []byte) (string, error) {
	ref := schema.SecretRefPrefix + schema.NewID()
	m[ref] = append([]byte{}, p...)
	return ref, nil
}

func (m memSecrets) Get(ref string) ([]byte, error) {
	if v, ok := m[ref]; ok {
		return v, nil
	}
	return nil, fmt.Errorf("no %s", ref)
}

type row struct {
	path, id string
	fields   map[string]any
}

func config(t *testing.T, sec memSecrets, rows ...row) *schema.Config {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	for i, r := range rows {
		o := reg.Object(r.path)
		id := r.id
		if o.Kind == schema.Singleton {
			id = schema.SingletonID
		} else if id == "" {
			id = fmt.Sprintf("01J00000000000000000000%03d", i)
		}
		rw := schema.NewRow(id, "")
		for k, v := range r.fields {
			if ss, ok := v.([]string); ok {
				as := make([]any, len(ss))
				for i, s := range ss {
					as[i] = s
				}
				v = as
			}
			f := o.Field(k)
			if f.Secret() {
				v, _ = sec.Put([]byte(v.(string)))
			}
			val, err := f.Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s: %v", r.path, k, err)
			}
			rw = rw.With(k, val)
		}
		b.Put(r.path, rw)
	}
	return b.Done()
}

func newSub(t *testing.T, sec memSecrets, now *time.Time) *Subsystem {
	t.Helper()
	dir := t.TempDir()
	s, err := New(Options{Dir: dir, Secrets: sec, KeySource: store.KeyFile{Path: filepath.Join(dir, "master.key")}, Now: func() time.Time { return *now }})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// apply runs one pass as the engine would: desired from the config with the subsystem's own layer,
// the plan, apply, and verify, and returns the ops.
func apply(t *testing.T, s *Subsystem, c *schema.Config) []recon.Op {
	t.Helper()
	reg, _ := all.Registry()
	e := &schema.Effective{Registry: reg, Config: c, Dynamic: s.Layer(c), Running: true}
	d, err := s.Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := s.Actual(context.Background())
	ops := s.Plan(d, a)
	if err := s.Check(context.Background(), ops); err != nil {
		t.Fatalf("check: %v", err)
	}
	if err := s.Apply(context.Background(), ops); err != nil {
		t.Fatal(err)
	}
	s.Verify(context.Background(), d)
	for len(s.kick) > 0 {
		<-s.kick
	}
	return ops
}

func layerCert(t *testing.T, s *Subsystem, c *schema.Config, path, id string) []*x509.Certificate {
	t.Helper()
	l := s.Layer(c)
	v, ok := l.Fields[schema.RowKey{Path: path, ID: id}]["certificate"]
	if !ok {
		return nil
	}
	chain, err := certs.ParseCerts([]byte(v.Value.Str()))
	if err != nil {
		t.Fatal(err)
	}
	return chain
}

func names(c *x509.Certificate) []string {
	out := append([]string{}, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		a, _ := netip.AddrFromSlice(ip)
		out = append(out, a.Unmap().String())
	}
	return out
}

func box(addr ...string) []row {
	rows := []row{
		{path: "/system/identity", fields: map[string]any{"name": "fw1"}},
		{path: "/firewall/zone", id: "01J0000000000000000000ZLAN", fields: map[string]any{"name": "lan", "interfaces": []string{"lan0"}, "management": []string{"ssh"}}},
		{path: "/firewall/zone", id: "01J0000000000000000000ZWAN", fields: map[string]any{"name": "wan", "interfaces": []string{"wan0"}}},
		{path: "/ip/address", fields: map[string]any{"address": "203.0.113.5/24", "interface": "wan0"}},
	}
	for i, a := range addr {
		rows = append(rows, row{path: ipfam.AddressPathFor(a), id: fmt.Sprintf("01J0000000000000000000A%03d", i), fields: map[string]any{"address": a, "interface": "lan0"}})
	}
	return rows
}

// The box CA is made on the first pass, constrained to the box's own names and the blocks its
// management addresses are in, and the management certificate is issued by it for the host name and
// those addresses, not the WAN's. A second pass changes nothing.
func TestCAAndManagementCertificate(t *testing.T) {
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	sec := memSecrets{}
	s := newSub(t, sec, &now)
	c := config(t, sec, box("192.0.2.1/24", "2001:db8::1/64", "10.1.2.3/24")...)
	ops := apply(t, s, c)
	if len(ops) != 2 || ops[0].Object != "box CA" || ops[1].Object != "certificate management" {
		t.Fatalf("first pass: %v", ops)
	}
	if again := apply(t, s, c); len(again) != 0 {
		t.Errorf("a second pass changed things: %v", again)
	}
	chain := layerCert(t, s, c, system.MgmtCertPath, schema.SingletonID)
	if len(chain) != 2 {
		t.Fatalf("the management chain: %v", chain)
	}
	if got, want := names(chain[0]), []string{"fw1", "10.1.2.3", "192.0.2.1", "2001:db8::1"}; !slices.Equal(got, want) {
		t.Errorf("names %v, want %v", got, want)
	}
	cons, ok := certs.ConstraintsOf(chain[1])
	if !ok {
		t.Fatal("the CA has no constraints")
	}
	var prefixes []string
	for _, p := range cons.Prefixes {
		prefixes = append(prefixes, p.String())
	}
	// 10.1.2.3 permits all of 10.0.0.0/8, a private block, and the documentation addresses only their
	// own prefix. The WAN's address isn't in it.
	if want := []string{"10.0.0.0/8", "192.0.2.0/24", "2001:db8::/64"}; !slices.Equal(prefixes, want) {
		t.Errorf("permitted prefixes %v, want %v", prefixes, want)
	}
	if !slices.Contains(cons.DNS, "fw1") || !slices.Contains(cons.DNS, "home.arpa") {
		t.Errorf("permitted names %v", cons.DNS)
	}
	if err := certs.Verify(chain, chain[1:], "192.0.2.1", now); err != nil {
		t.Errorf("the management certificate doesn't verify under the box CA: %v", err)
	}
	// The key in the layer is the certificate's.
	ref := s.Layer(c).Fields[schema.RowKey{Path: system.MgmtCertPath, ID: schema.SingletonID}]["private-key"].Value.Str()
	key, err := certs.ParseKey(sec[ref], "")
	if err != nil || !certs.KeyMatches(chain[0], key) {
		t.Errorf("the layer's key isn't the certificate's: %v", err)
	}

	// Renumbered within 10/8: issued again, covered. Renumbered out to 198.51.100.1: left out, said so.
	c2 := config(t, sec, box("192.0.2.1/24", "2001:db8::1/64", "10.9.9.9/24")...)
	if ops := apply(t, s, c2); len(ops) != 1 || !strings.Contains(ops[0].Detail, "changed") {
		t.Fatalf("renumbering: %v", ops)
	}
	if got := names(layerCert(t, s, c2, system.MgmtCertPath, schema.SingletonID)[0]); !slices.Contains(got, "10.9.9.9") {
		t.Errorf("after renumbering within 10/8: %v", got)
	}
	c3 := config(t, sec, box("198.51.100.1/24")...)
	apply(t, s, c3)
	got := names(layerCert(t, s, c3, system.MgmtCertPath, schema.SingletonID)[0])
	if slices.Contains(got, "198.51.100.1") || !slices.Contains(got, "fw1") {
		t.Errorf("an address outside the CA's constraints: %v", got)
	}
	d, _ := s.Desired(&schema.Effective{Registry: mustReg(t), Config: c3, Dynamic: s.Layer(c3)})
	if !hasAlert(s.Alerts(context.Background(), d), "certificate-uncovered:management") {
		t.Error("no alarm for the uncovered address")
	}
	apply(t, s, c2)
	if hasAlert(s.Alerts(context.Background(), mustDesired(t, s, c2)), "certificate-uncovered:management") {
		t.Error("the control: an alarm with every name covered")
	}
	apply(t, s, c3)

	// Renewal: two thirds of 397 days on, Actual calls it stale and the pass issues it again.
	before := layerCert(t, s, c3, system.MgmtCertPath, schema.SingletonID)[0]
	now = now.Add(265 * 24 * time.Hour)
	if ops := apply(t, s, c3); len(ops) != 1 || !strings.Contains(ops[0].Detail, "renewal due") {
		t.Fatalf("renewal: %v", ops)
	}
	if after := layerCert(t, s, c3, system.MgmtCertPath, schema.SingletonID)[0]; after.Equal(before) {
		t.Error("not issued again")
	}
}

func mustReg(t *testing.T) *schema.Registry {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	return reg
}

func mustDesired(t *testing.T, s *Subsystem, c *schema.Config) State {
	d, err := s.Desired(&schema.Effective{Registry: mustReg(t), Config: c, Dynamic: s.Layer(c)})
	if err != nil {
		t.Fatal(err)
	}
	return d.(State)
}

func hasAlert(list []recon.Alert, kind string) bool {
	return slices.ContainsFunc(list, func(a recon.Alert) bool { return a.Kind == kind })
}

// local-ca and self-signed rows are issued, a change to what one is for issues it again, a disabled
// one goes, and rotating the CA makes every local-ca one stale while the self-signed one stays.
func TestLocalRows(t *testing.T) {
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	sec := memSecrets{}
	s := newSub(t, sec, &now)
	const la, ss = "01J0000000000000000000LOCA", "01J0000000000000000000SELF"
	rows := append(box("192.0.2.1/24"),
		row{path: system.CertPath, id: la, fields: map[string]any{"name": "ntsa", "subject-alt-name": []string{"fw1", "192.0.2.1"}}},
		row{path: system.CertPath, id: ss, fields: map[string]any{"name": "self", "source": "self-signed", "common-name": "self.example.org", "key-type": "rsa", "days-valid": 30}})
	c := config(t, sec, rows...)
	apply(t, s, c)
	l := layerCert(t, s, c, system.CertPath, la)
	if len(l) != 2 || !slices.Equal(names(l[0]), []string{"fw1", "192.0.2.1"}) {
		t.Fatalf("the local-ca row: %v", l)
	}
	self := layerCert(t, s, c, system.CertPath, ss)
	if len(self) != 1 || self[0].Subject.CommonName != "self.example.org" || certs.SpecOf(self[0].PublicKey).String() != "rsa 2048" ||
		self[0].NotAfter.Sub(self[0].NotBefore) != 30*24*time.Hour+5*time.Minute {
		t.Errorf("the self-signed row: %+v", self)
	}
	// Rotating the CA: the local-ca row is issued again, under the new CA, and the self-signed one isn't.
	d := mustDesired(t, s, c)
	// An ACME account's key is in the same store; rotating the CA must leave it (control: it reads
	// before the rotation).
	acctKey, err := s.keys.Put([]byte("account key stand-in"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.update(func(st *state) { st.Accounts["acct"] = &account{KeyRef: acctKey} }); err != nil {
		t.Fatal(err)
	}
	if _, err := s.keys.Get(acctKey); err != nil {
		t.Fatalf("control: the account key doesn't read before the rotation: %v", err)
	}
	if err := s.makeCA(d.CA); err != nil {
		t.Fatal(err)
	}
	if _, err := s.keys.Get(acctKey); err != nil {
		t.Errorf("rotating the box CA removed an ACME account's key: %v", err)
	}
	ops := apply(t, s, c)
	if len(ops) != 2 || !strings.Contains(ops[0].Detail+ops[1].Detail, "box CA changed") {
		t.Errorf("after rotate: %v", ops)
	}
	if l2 := layerCert(t, s, c, system.CertPath, la); l2[1].Equal(l[1]) {
		t.Error("the local-ca row is still under the old CA")
	}
	if !layerCert(t, s, c, system.CertPath, ss)[0].Equal(self[0]) {
		t.Error("rotating the CA changed the self-signed row")
	}
	// Disabled: it goes from the layer and the store.
	rows[len(rows)-2].fields["disabled"] = true
	c = config(t, sec, rows...)
	ops = apply(t, s, c)
	if len(ops) != 1 || ops[0].Kind != "remove" || layerCert(t, s, c, system.CertPath, la) != nil {
		t.Errorf("disabling: %v", ops)
	}
}

// An imported key has to be its certificate's, checked at commit, with the matching key as the
// control. Expiry raises the alarm from the first warning reached, and not before.
func TestImportedRowsAndExpiry(t *testing.T) {
	now := time.Now()
	sec := memSecrets{}
	s := newSub(t, sec, &now)
	key, _ := certs.GenerateKey(certs.KeySpec{Type: "ec"})
	other, _ := certs.GenerateKey(certs.KeySpec{Type: "ec"})
	mk := func(life time.Duration) string {
		c, _ := certs.SelfSigned(certs.LeafRequest{Subject: certs.Subject{CommonName: "imp.example.org"}, Names: certs.SplitNames([]string{"imp.example.org"}), Lifetime: life}, key)
		return certs.EncodeCerts([]*x509.Certificate{c})
	}
	pk, _ := certs.MarshalKey(key)
	po, _ := certs.MarshalKey(other)
	const id = "01J0000000000000000000IMPT"
	imp := func(life time.Duration, k []byte) *schema.Config {
		return config(t, sec, append(box("192.0.2.1/24"), row{path: system.CertPath, id: id, fields: map[string]any{"name": "imp", "source": "imported",
			"certificate": mk(life), "private-key": string(k)}})...)
	}
	reg := mustReg(t)
	try := func(c *schema.Config) error {
		d, _ := s.Desired(&schema.Effective{Registry: reg, Config: c})
		a, _ := s.Actual(context.Background())
		return s.Check(context.Background(), s.Plan(d, a))
	}
	if err := try(imp(60*24*time.Hour, po)); err == nil || !strings.Contains(err.Error(), "E-CERT-5") {
		t.Errorf("a key that isn't the certificate's: %v", err)
	}
	c := imp(60*24*time.Hour, pk)
	if err := try(c); err != nil {
		t.Errorf("the control, its own key: %v", err)
	}
	apply(t, s, c)
	if a := s.Alerts(context.Background(), mustDesired(t, s, c)); hasAlert(a, "certificate-expiring:imp") {
		t.Errorf("an alarm 60 days out, with 30d the first warning: %v", a)
	}
	c = imp(20*24*time.Hour, pk)
	apply(t, s, c)
	a := s.Alerts(context.Background(), mustDesired(t, s, c))
	if !hasAlert(a, "certificate-expiring:imp") {
		t.Errorf("no alarm 20 days out: %v", a)
	}
	now = now.Add(21 * 24 * time.Hour)
	if a := s.Alerts(context.Background(), mustDesired(t, s, c)); !hasAlert(a, "certificate-expired:imp") || hasAlert(a, "certificate-expiring:imp") {
		t.Errorf("once ended: %v", a)
	}
}

// Every threshold of expiry-warning does something. Walking a certificate's last days across
// the defaults (30d, 7d, 1d) gives the one alarm its text at the smallest threshold reached and a
// rising severity at each, which the engine makes an event of; before the first, nothing (the control).
func TestEveryExpiryThresholdCounts(t *testing.T) {
	now := time.Now()
	sec := memSecrets{}
	s := newSub(t, sec, &now)
	key, _ := certs.GenerateKey(certs.KeySpec{Type: "ec"})
	c0, _ := certs.SelfSigned(certs.LeafRequest{Subject: certs.Subject{CommonName: "imp.example.org"}, Names: certs.SplitNames([]string{"imp.example.org", "2001:db8::7", "192.0.2.7"}), Lifetime: 40 * 24 * time.Hour}, key)
	pk, _ := certs.MarshalKey(key)
	cfg := config(t, sec, append(box("192.0.2.1/24"), row{path: system.CertPath, id: "01J0000000000000000000IMPT", fields: map[string]any{"name": "imp", "source": "imported",
		"certificate": certs.EncodeCerts([]*x509.Certificate{c0}), "private-key": string(pk)}})...)
	apply(t, s, cfg)
	end := c0.NotAfter
	alertAt := func(left time.Duration) (recon0 string, sev string, ok bool) {
		now = end.Add(-left)
		for _, a := range s.Alerts(context.Background(), mustDesired(t, s, cfg)) {
			if a.Kind == "certificate-expiring:imp" {
				return a.Detail, a.Severity, true
			}
		}
		return "", "", false
	}
	if _, _, ok := alertAt(35 * 24 * time.Hour); ok {
		t.Fatal("an alarm 35 days out")
	}
	var sevs []string
	for _, step := range []struct {
		left time.Duration
		in   string
	}{{29 * 24 * time.Hour, "within 30d"}, {6 * 24 * time.Hour, "within 7d"}, {20 * time.Hour, "within 1d"}} {
		d, sev, ok := alertAt(step.left)
		if !ok || !strings.Contains(d, step.in) {
			t.Fatalf("%s left: %q %v, want %q", step.left, d, ok, step.in)
		}
		sevs = append(sevs, sev)
	}
	if sevs[0] != "warning" || sevs[1] != "error" || sevs[2] != "critical" {
		t.Errorf("severities down the thresholds: %v", sevs)
	}
	if expirySeverity(0, 1) != "warning" {
		t.Errorf("one threshold: %s", expirySeverity(0, 1))
	}
}
