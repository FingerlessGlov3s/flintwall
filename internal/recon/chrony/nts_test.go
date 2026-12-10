package chrony

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
)

// What NTS writes, from services.md's rows: set 0 and the client's settings, a source's own set
// with certset, ntsport, and the server's directives, with a missing certificate said as waiting.
func TestChronyNTSConfig(t *testing.T) {
	const ca, srv = "01J0000000000000000000CA01", "01J0000000000000000000SRV1"
	ref := "secret:01J0000000000000000000KEY1"
	rows := []row{
		{path: system.CertPath, id: ca, fields: map[string]any{"name": "ca", "source": "imported", "certificate": system.SamplePEM, "trusted": true}},
		{path: system.CertPath, id: srv, fields: map[string]any{"name": "srv", "source": "imported", "certificate": system.SamplePEM, "private-key": ref}},
		{path: "/system/ntp/client", fields: map[string]any{"trusted-certs": []string{ca}, "nosystemcert": true, "nts-refresh": "2d"}},
		{path: "/system/ntp/client/server", fields: map[string]any{"address": "nts.example.org", "nts": true, "ntsport": 4461, "trusted-certs": []string{ca}}},
		{path: "/system/ntp/server", fields: map[string]any{"disabled": false, "nts-server": true, "nts-certificate": srv, "nts-port": 4462, "nts-processes": 2,
			"max-nts-connections": 50, "nts-rotate": "1d", "nts-ratelimit-interval": 4, "nts-ratelimit-burst": 9, "nts-server-name": "time.example.org"}},
	}
	st, err := New(Options{Dir: "/var/lib/flintwall/ntp", KeyDir: "/run/flintwall/ntp"}).Desired(effective(t, rows...))
	if err != nil {
		t.Fatal(err)
	}
	d := st.(State)
	has(t, d.Conf, "ntsrefresh 172800", "nosystemcert", "ntstrustedcerts 0 /var/lib/flintwall/ntp/trusted/set0.pem",
		"ntstrustedcerts 1 /var/lib/flintwall/ntp/trusted/set1.pem", "ntsservercert /run/flintwall/ntp/nts-server.crt",
		"ntsserverkey /run/flintwall/ntp/nts-server.key", "ntsport 4462", "ntsprocesses 2", "maxntsconnections 50", "ntsrotate 86400",
		"ntsratelimit interval 4 burst 9", "ntsntpserver time.example.org")
	if !strings.Contains(d.Sources, " nts ntsport 4461 certset 1") {
		t.Errorf("the source line: %s", d.Sources)
	}
	if d.Bundles["set0.pem"] != system.SamplePEM || d.Bundles["set1.pem"] != system.SamplePEM || d.ServerKey != ref || d.ServerCert == "" {
		t.Errorf("bundles %v, key %q", d.Bundles, d.ServerKey)
	}
	// A certificate the config can't reach yet: the server waits, and says so, with no NTS lines.
	rows[4].fields["nts-certificate"] = "management"
	st, _ = New(Options{Dir: "/var/lib/flintwall/ntp", KeyDir: "/run/flintwall/ntp"}).Desired(effective(t, rows...))
	if d := st.(State); d.Waiting == "" || strings.Contains(d.Conf, "ntsservercert") {
		t.Errorf("with no management certificate yet: %q\n%s", d.Waiting, d.Conf)
	}
}

// A source's own trusted-certs is a reload and not a restart: chronyd reads a set's file when it
// starts a key exchange for a source, so the file is rewritten and the sources that use it are taken
// away and put back by two reloads. The client's own set (set 0) is read once and kept, and a change
// of it, or of the number of sets, still restarts chronyd.
func TestSourceTrustedCertsIsAReload(t *testing.T) {
	const ca1, ca2 = "01J0000000000000000000CA01", "01J0000000000000000000CA02"
	const pemA, pemB = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", "-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----\n"
	mk := func(srcCerts string, client map[string]any) []row {
		return []row{
			{path: system.CertPath, id: ca1, fields: map[string]any{"name": "ca1", "source": "imported", "certificate": newCA(t, "ca one"), "trusted": true}},
			{path: system.CertPath, id: ca2, fields: map[string]any{"name": "ca2", "source": "imported", "certificate": newCA(t, "ca two"), "trusted": true}},
			{path: "/system/ntp/client", fields: client},
			{path: "/system/ntp/client/server", fields: map[string]any{"address": "nts.example.org", "nts": true, "trusted-certs": []string{srcCerts}}},
		}
	}
	dir := t.TempDir()
	var runs []string
	s := New(Options{Dir: dir, Exec: func(_ context.Context, name string, args ...string) ([]byte, error) {
		runs = append(runs, strings.Join(args, " "))
		// What the sources file holds when chronyc is asked to reload it.
		b, _ := os.ReadFile(filepath.Join(dir, "sources", "flintwall.sources"))
		runs = append(runs, "file:"+strings.ReplaceAll(strings.TrimSpace(string(b)), "\n", "|"))
		return nil, nil
	}})
	des := func(rows []row) State {
		st, err := s.Desired(effective(t, rows...))
		if err != nil {
			t.Fatal(err)
		}
		return st.(State)
	}
	client := map[string]any{"nosystemcert": true}
	base := des(mk(ca1, client))
	// What is on disk after the first start: as Apply's restart leaves it.
	os.MkdirAll(filepath.Join(dir, "sources"), 0o755)
	os.MkdirAll(filepath.Join(dir, "trusted"), 0o755)
	os.WriteFile(filepath.Join(dir, "conf.model"), []byte(base.Conf), 0o644)
	os.WriteFile(filepath.Join(dir, "sources", "flintwall.sources"), []byte(base.Sources), 0o644)
	for n, b := range base.Bundles {
		os.WriteFile(filepath.Join(dir, "trusted", n), []byte(b), 0o644)
	}
	actual := func() State {
		a, err := s.Actual(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		st := a.(State)
		st.Running = true
		return st
	}
	if ops := s.Plan(base, actual()); len(ops) != 0 {
		t.Fatalf("nothing changed: %v", ops)
	}
	// The source's set holds another certificate now: the same config, other bytes in set1.pem.
	next := base
	next.Bundles = map[string]string{"set0.pem": base.Bundles["set0.pem"], "set1.pem": pemB}
	for n, b := range base.Bundles {
		if n == "set0.pem" {
			next.Bundles[n] = b
		}
	}
	ops := s.Plan(next, actual())
	if len(ops) != 1 || ops[0].Kind != "recert" || ops[0].Impact != schema.Live {
		t.Fatalf("a source's set changed is a live recert, not a restart: %v", ops)
	}
	// chronyd's saved cookies for the source it was taken away: they must not come back with it.
	os.MkdirAll(filepath.Join(dir, "nts"), 0o755)
	os.WriteFile(filepath.Join(dir, "nts", "192.0.2.1.nts"), []byte("cookies"), 0o600)
	if err := s.Apply(context.Background(), ops); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "nts", "192.0.2.1.nts")); err == nil {
		t.Error("the source's saved cookies are kept, so it would come back without a key exchange")
	}
	got, _ := os.ReadFile(filepath.Join(dir, "trusted", "set1.pem"))
	if string(got) != pemB {
		t.Errorf("set1.pem holds %q", got)
	}
	// Two reloads: the first with the source away, the second with it back.
	if len(runs) != 4 || !strings.HasSuffix(runs[0], "reload sources") || strings.Contains(runs[1], "nts.example.org") || !strings.HasSuffix(runs[2], "reload sources") || !strings.Contains(runs[3], "certset 1") {
		t.Errorf("chronyc was run as %q", runs)
	}
	// Controls: the client's own set, and a new set, restart.
	c0 := base
	c0.Conf += "# set0.pem changed\n"
	if ops := s.Plan(c0, actual()); len(ops) != 1 || ops[0].Kind != "restart" {
		t.Errorf("a change of set 0 is a restart: %v", ops)
	}
	more := base
	more.Conf += "ntstrustedcerts 2 " + dir + "/trusted/set2.pem\n"
	more.Bundles = map[string]string{"set0.pem": "x", "set1.pem": "x", "set2.pem": "x"}
	if ops := s.Plan(more, actual()); len(ops) != 1 || ops[0].Kind != "restart" {
		t.Errorf("another set is a restart: %v", ops)
	}
	// The conf no longer names a hash for set 1, so changing it cannot change the conf.
	a, b := des(mk(ca1, client)), des(mk(ca2, client))
	if a.Bundles["set1.pem"] == b.Bundles["set1.pem"] || a.Bundles["set1.pem"] == "" {
		t.Fatalf("the two sets should hold different certificates: %q %q", a.Bundles["set1.pem"], b.Bundles["set1.pem"])
	}
	if a.Conf != b.Conf {
		t.Errorf("a source's trusted-certs changed the part of the config that restarts chronyd:\n%s\n--\n%s", a.Conf, b.Conf)
	}
}

// newCA is a self-signed certificate as PEM, a different one for each name.
func newCA(t *testing.T, name string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// A trusted row that is disabled, or is not marked trusted, is no root for NTS, in a client's
// own set or a source's. The control is the same config with the row enabled and trusted.
func TestChronyNTSTrustsOnlyEnabledTrustedRows(t *testing.T) {
	const ca = "01J0000000000000000000CA01"
	conf := func(f map[string]any) State {
		t.Helper()
		fields := map[string]any{"name": "ca", "source": "imported", "certificate": system.SamplePEM}
		for k, v := range f {
			fields[k] = v
		}
		return desired(t,
			row{path: system.CertPath, id: ca, fields: fields},
			row{path: "/system/ntp/client", fields: map[string]any{"trusted-certs": []string{ca}, "nosystemcert": true}},
			row{path: "/system/ntp/client/server", fields: map[string]any{"address": "nts.example.org", "nts": true, "trusted-certs": []string{ca}}})
	}
	if d := conf(map[string]any{"trusted": true}); d.Bundles["set0.pem"] != system.SamplePEM || d.Bundles["set1.pem"] != system.SamplePEM {
		t.Fatalf("control: bundles %v", d.Bundles)
	}
	for name, f := range map[string]map[string]any{
		"disabled":    {"trusted": true, "disabled": true},
		"not trusted": {"trusted": false},
	} {
		d := conf(f)
		for set, pem := range d.Bundles {
			if strings.Contains(pem, "BEGIN CERTIFICATE") {
				t.Errorf("%s: %s still holds the row's certificate", name, set)
			}
		}
	}
}
