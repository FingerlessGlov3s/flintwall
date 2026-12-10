package container

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/container/ctl"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	ct "flintwall.org/flintwall/internal/schema/container"
)

const (
	zApps = "01J0000000000000000000ZAPP"
	zWAN  = "01J0000000000000000000ZWAN"
	netID = "01J00000000000000000000NET"
	ctID  = "01J000000000000000000000CT"
)

func netCfg(t *testing.T, addr6 string) *schema.Config {
	reg, _ := all.Registry()
	b := schema.EmptyConfig().Edit()
	put := func(path, id string, f map[string]any) {
		r := schema.NewRow(id, "")
		if reg.Object(path).Kind == schema.Singleton {
			r = schema.NewRow(schema.SingletonID, "")
		}
		for k, v := range f {
			if ss, ok := v.([]string); ok {
				var as []any
				for _, x := range ss {
					as = append(as, x)
				}
				v = as
			}
			val, err := reg.Object(path).Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s: %v", path, k, err)
			}
			r = r.With(k, val)
		}
		b.Put(path, r)
	}
	put("/interface/bridge", "01J0000000000000000000BR01", map[string]any{"name": "ctnet-apps"})
	put("/ip/address", "01J0000000000000000000AD01", map[string]any{"address": "192.0.2.1/24", "interface": "ctnet-apps"})
	put("/ipv6/address", "01J0000000000000000000AD02", map[string]any{"address": "2001:db8:1::1/64", "interface": "ctnet-apps"})
	put("/firewall/zone", zApps, map[string]any{"name": "APPS", "interfaces": []string{"ctnet-apps"}})
	put("/firewall/zone", zWAN, map[string]any{"name": "WAN", "interfaces": []string{"wan0"}})
	put("/container/registry", "01J0000000000000000000RG01", map[string]any{"name": "r", "host": "registry.example.org", "signature-policy": "warn"})
	put(ct.NetworkPath, netID, map[string]any{"name": "apps", "interface": "ctnet-apps"})
	c := map[string]any{"name": "web", "image": "registry.example.org/apps/web:1@" + ct.SampleDigest, "network": netID, "address": "192.0.2.10"}
	if addr6 != "" {
		c["address6"] = addr6
	}
	put(ct.Path, ctID, c)
	return b.Done()
}

// Each staged row passes its own fields' types, as the engine's staging will check them.
func checkRows(t *testing.T, rows []Staged) {
	reg, _ := all.Registry()
	for _, r := range rows {
		o := reg.Object(r.Path)
		for k, v := range r.Fields {
			f := o.Field(k)
			if f == nil {
				t.Fatalf("%s has no field %s", r.Path, k)
			}
			if _, err := f.Type.Normalize(v); err != nil {
				t.Errorf("%s %s=%v: %v", r.Path, k, v, err)
			}
		}
	}
}

func TestPublishRowsBothFamilies(t *testing.T) {
	cfg := netCfg(t, "2001:db8:1::10")
	row, _ := cfg.Row(ct.Path, ctID)
	rows, err := PublishRows(cfg, row, map[string]any{"protocol": "tcp", "port": 8080, "external-port": 443, "from-zone": "WAN"})
	if err != nil {
		t.Fatal(err)
	}
	checkRows(t, rows)
	if len(rows) != 4 {
		t.Fatalf("%d rows", len(rows))
	}
	b, _ := json.Marshal(rows)
	for _, want := range []string{`"to-addresses":"192.0.2.10"`, `"to-addresses":"2001:db8:1::10"`, `"dst-port":["443"]`, `"to-ports":"8080"`,
		`"dst-address-type":"local"`, `"from":"` + zWAN + `"`, `"to":"` + zApps + `"`, `"comment":"publish web tcp/8080"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("no %s in %s", want, b)
		}
	}
	if rows, _ := PublishRows(cfg, row, map[string]any{"protocol": "udp", "port": 53, "from-zone": "WAN", "family": "ipv4"}); len(rows) != 2 {
		t.Errorf("ipv4 only: %d rows", len(rows))
	}
	for _, bad := range []map[string]any{{"protocol": "tcp", "port": 1, "from-zone": "NOPE"}, {"protocol": "tcp", "from-zone": "WAN"}} {
		if _, err := PublishRows(cfg, row, bad); err == nil {
			t.Errorf("%v taken", bad)
		}
	}
	// A following address6 can't be written as a literal, which would stop following.
	cfg = netCfg(t, "::10")
	row, _ = cfg.Row(ct.Path, ctID)
	if _, err := PublishRows(cfg, row, map[string]any{"protocol": "tcp", "port": 80, "from-zone": "WAN", "family": "ipv6"}); err == nil {
		t.Error("a following address6 was published as a literal")
	}
}

type stager struct{ calls []string }

func (s *stager) env(cfg *schema.Config) *recon.ActionEnv {
	return &recon.ActionEnv{
		Running: func() *schema.Effective { return &schema.Effective{Config: cfg} },
		Stage: func(cand, path string, f map[string]any) error {
			s.calls = append(s.calls, fmt.Sprintf("add %s %s %v", cand, path, f["digest"]))
			return nil
		},
		StageSet: func(cand, path, sel string, f map[string]any) error {
			s.calls = append(s.calls, fmt.Sprintf("set %s %s %s %v", cand, path, sel, f["image"]))
			return nil
		},
	}
}

type pullMgr struct {
	fakeMgr
	digest string
}

func (m *pullMgr) Call(r ctl.Request) (ctl.Response, error) {
	m.fakeMgr.Call(r)
	b, _ := json.Marshal(map[string]string{"digest": m.digest, "signature-state": "verified"})
	return ctl.Response{OK: true, Result: b}, nil
}

// pull writes the image's row into the candidate it names, and refuses with none (A-696).
func TestPullStagesTheImageRow(t *testing.T) {
	s, o, _ := setup()
	o.running = true
	pm := &pullMgr{digest: "sha256:" + strings.Repeat("b", 64)}
	s.o.Manager = pm
	cfg := netCfg(t, "")
	st := &stager{}
	ctx := recon.WithActionEnv(context.Background(), st.env(cfg))
	if _, err := s.Action(ctx, ct.ImagePath, "pull", nil, "", map[string]any{"reference": "registry.example.org/apps/web:2"}); err == nil {
		t.Error("a pull with no candidate wrote nowhere and said nothing")
	}
	out, err := s.Action(ctx, ct.ImagePath, "pull", nil, "", map[string]any{"reference": "registry.example.org/apps/web:2", "candidate": "c1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(st.calls) != 1 || st.calls[0] != "add c1 /container/image "+pm.digest || out["digest"] != pm.digest {
		t.Errorf("%v %v", st.calls, out)
	}
	// A digest already in config is no new row.
	pm.digest = ct.SampleDigest
	st.calls = nil
	cfg2 := netCfg(t, "")
	reg, _ := all.Registry()
	d, _ := reg.Object(ct.ImagePath).Field("digest").Type.Normalize(ct.SampleDigest)
	rf, _ := reg.Object(ct.ImagePath).Field("reference").Type.Normalize("registry.example.org/apps/web:1")
	b := cfg2.Edit()
	b.Put(ct.ImagePath, schema.NewRow("01J0000000000000000000IM01", "").With("digest", d).With("reference", rf))
	ctx = recon.WithActionEnv(context.Background(), st.env(b.Done()))
	if _, err := s.Action(ctx, ct.ImagePath, "pull", nil, "", map[string]any{"reference": "registry.example.org/apps/web:1", "candidate": "c1"}); err != nil || len(st.calls) != 0 {
		t.Errorf("%v %v", err, st.calls)
	}
}

func TestUpdateStagesTheNewDigest(t *testing.T) {
	s, o, _ := setup()
	o.running = true
	pm := &pullMgr{digest: "sha256:" + strings.Repeat("c", 64)}
	s.o.Manager = pm
	cfg := netCfg(t, "")
	st := &stager{}
	reg, _ := all.Registry()
	eff := &schema.Effective{Registry: reg, Config: cfg}
	row, ok := eff.Row(ct.Path, ctID)
	if !ok {
		t.Fatal("no row")
	}
	ctx := recon.WithActionEnv(context.Background(), st.env(cfg))
	if _, err := s.Action(ctx, ct.Path, "update", &row, "web", map[string]any{"candidate": "c1"}); err != nil {
		t.Fatal(err)
	}
	if len(st.calls) != 2 || !strings.Contains(st.calls[1], "set c1 /container "+ctID+" registry.example.org/apps/web:1@"+pm.digest) {
		t.Errorf("%v", st.calls)
	}
}

// Found on the lab: a registry's ca-certificate reached nothing, as no one gave its PEM, and the
// pull fell back to the system's CAs without a word. It goes to the manager now, and a CA with no
// certificate yet refuses the pull rather than trust the system bundle. The control: no
// ca-certificate, no ca-pem.
func TestRegistryCAReachesThePull(t *testing.T) {
	reg, _ := all.Registry()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Lab CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	with := func(cfg *schema.Config, path, id string, f map[string]any) *schema.Config {
		b := cfg.Edit()
		row, ok := cfg.Row(path, id)
		if !ok {
			row = schema.NewRow(id, "")
		}
		for k, v := range f {
			val, err := reg.Object(path).Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s: %v", path, k, err)
			}
			row = row.With(k, val)
		}
		b.Put(path, row)
		return b.Done()
	}
	s, _, _ := setup()
	ref, _ := ct.ParseRef("registry.example.org/apps/web:1")
	cfg := netCfg(t, "")
	if ra, err := s.registryArgs(cfg, ref); err != nil || ra["ca-pem"] != nil {
		t.Fatalf("control: %v %v", ra["ca-pem"], err)
	}
	cfg = with(cfg, "/system/certificate", "01J0000000000000000000CA01", map[string]any{"name": "lab-ca", "source": "imported", "trusted": true, "certificate": caPEM})
	cfg = with(cfg, ct.RegistryPath, "01J0000000000000000000RG01", map[string]any{"ca-certificate": "01J0000000000000000000CA01"})
	ra, err := s.registryArgs(cfg, ref)
	if err != nil || !strings.Contains(fmt.Sprint(ra["ca-pem"]), "BEGIN CERTIFICATE") {
		t.Fatalf("the CA didn't reach the pull: %v %v", ra["ca-pem"], err)
	}
	cfg = with(cfg, "/system/certificate", "01J0000000000000000000CA02", map[string]any{"name": "later", "source": "local-ca"})
	cfg = with(cfg, ct.RegistryPath, "01J0000000000000000000RG01", map[string]any{"ca-certificate": "01J0000000000000000000CA02"})
	if _, err := s.registryArgs(cfg, ref); err == nil {
		t.Error("a CA with no certificate yet fell back to the system's")
	}
	// The CA row is trusted in force: disabled, or not marked trusted, it is refused, and the
	// same row enabled and trusted is the control.
	cfg = with(cfg, ct.RegistryPath, "01J0000000000000000000RG01", map[string]any{"ca-certificate": "01J0000000000000000000CA01"})
	if ra, err := s.registryArgs(cfg, ref); err != nil || ra["ca-pem"] == nil {
		t.Fatalf("control: the enabled trusted row: %v %v", ra["ca-pem"], err)
	}
	for name, f := range map[string]map[string]any{"disabled": {"disabled": true}, "not trusted": {"trusted": false}} {
		if ra, err := s.registryArgs(with(cfg, "/system/certificate", "01J0000000000000000000CA01", f), ref); err == nil {
			t.Errorf("%s: the registry's CA was still given: %v", name, ra["ca-pem"])
		}
	}
}

// waitMgr records each request's Wait.
type waitMgr struct{ waits map[string]time.Duration }

func (m *waitMgr) Call(r ctl.Request) (ctl.Response, error) {
	m.waits[r.Op] = r.Wait
	b, _ := json.Marshal(map[string]string{"digest": ct.SampleDigest})
	return ctl.Response{OK: true, Result: b}, nil
}

// A request that talks to a registry waits the row's pull-timeout and a margin, not the client's
// 30 s (found on the lab). The control: an ordinary request doesn't ask for more.
func TestRegistryRequestsWaitThePullTimeout(t *testing.T) {
	s, o, _ := setup()
	o.running = true
	m := &waitMgr{waits: map[string]time.Duration{}}
	s.o.Manager = m
	cfg := netCfg(t, "")
	ref, _ := ct.ParseRef("registry.example.org/apps/web:1")
	if _, err := s.resolve(cfg, ref); err != nil {
		t.Fatal(err)
	}
	if m.waits["resolve"] != 630*time.Second {
		t.Errorf("resolve waits %s, not pull-timeout's 600s and 30s", m.waits["resolve"])
	}
	m.Call(ctl.Request{Op: "status"})
	if m.waits["status"] != 0 {
		t.Error("control: status asked for a wait")
	}
}

// A pull is refused outside its registry's repository-prefix by path segment: with the
// prefix `apps`, `apps/web` is allowed and `apps-other/web` is not, whether the prefix is written
// with a slash or without. Controls: the allowed reference, and a registry with no prefix.
func TestPullPrefixIsBySegment(t *testing.T) {
	cfg := netCfg(t, "")
	ref := func(repo string) ct.Ref {
		r, ok := ct.ParseRef("registry.example.org/" + repo + ":1")
		if !ok {
			t.Fatalf("reference %s", repo)
		}
		return r
	}
	if err := prefixCheck(cfg, ref("apps-other/web")); err != nil {
		t.Fatalf("control: a registry with no prefix refused: %v", err)
	}
	for _, prefix := range []string{"apps", "apps/"} {
		reg, _ := all.Registry()
		row, _ := cfg.Row(ct.RegistryPath, "01J0000000000000000000RG01")
		v, err := reg.Object(ct.RegistryPath).Field("repository-prefix").Type.Normalize(prefix)
		if err != nil {
			t.Fatal(err)
		}
		b := cfg.Edit()
		b.Put(ct.RegistryPath, row.With("repository-prefix", v))
		c := b.Done()
		if err := prefixCheck(c, ref("apps/web")); err != nil {
			t.Errorf("prefix %q refused apps/web: %v", prefix, err)
		}
		if err := prefixCheck(c, ref("apps-other/web")); !isArgCode(err, "E-CT-30") {
			t.Errorf("prefix %q let apps-other/web through: %v", prefix, err)
		}
	}
}
