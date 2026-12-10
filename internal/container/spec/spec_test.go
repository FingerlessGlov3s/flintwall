package spec

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	ct "flintwall.org/flintwall/internal/schema/container"
)

func cfg(t *testing.T, rows ...[3]any) *schema.Config {
	t.Helper()
	reg, _ := all.Registry()
	b := schema.EmptyConfig().Edit()
	for i, r := range rows {
		path, id, fields := r[0].(string), r[1].(string), r[2].(map[string]any)
		if id == "" {
			id = fmt.Sprintf("01J00000000000000000000%03d", i)
		}
		o := reg.Object(path)
		rw := schema.NewRow(id, "")
		for k, v := range fields {
			if ss, ok := v.([]string); ok {
				as := []any{}
				for _, s := range ss {
					as = append(as, s)
				}
				v = as
			}
			val, err := o.Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s: %v", path, k, err)
			}
			rw = rw.With(k, val)
		}
		b.Put(path, rw)
	}
	return b.Done()
}

const (
	ctID  = "01J000000000000000000000CT"
	netID = "01J00000000000000000000NET"
)

func TestBuildAppliesDefaultsAndResolves(t *testing.T) {
	c := cfg(t,
		[3]any{"/interface/bridge", "", map[string]any{"name": "ctnet-apps"}},
		[3]any{"/ip/address", "", map[string]any{"address": "192.0.2.1/24", "interface": "ctnet-apps"}},
		[3]any{"/ipv6/address", "", map[string]any{"address": "2001:db8:1::1/64", "interface": "ctnet-apps"}},
		[3]any{"/firewall/zone", "", map[string]any{"name": "APPS", "interfaces": []string{"ctnet-apps"}}},
		[3]any{"/container/network", netID, map[string]any{"name": "apps", "interface": "ctnet-apps"}},
		[3]any{"/container", ctID, map[string]any{"name": "web", "image": "registry.example.org/apps/web:1@" + ct.SampleDigest,
			"network": netID, "address": "192.0.2.10", "address6": "::10", "cpu-max": "1.5", "sysctl": []string{"net.core.somaxconn=512"}}},
		[3]any{"/container/mount", "", map[string]any{"container": ctID, "name": "deep", "destination": "/data/sub"}},
		[3]any{"/container/mount", "", map[string]any{"container": ctID, "name": "data", "destination": "/data"}},
		[3]any{"/container/env", "", map[string]any{"container": ctID, "name": "B", "value": "2"}},
		[3]any{"/container/env", "", map[string]any{"container": ctID, "name": "A", "secret": "secret:01J00000000000000000000001"}},
	)
	row, _ := c.Row("/container", ctID)
	s, err := Build(c, row, IDs{Veth: 7, Userns: 3})
	if err != nil {
		t.Fatal(err)
	}
	checks := map[string][2]any{
		"digest":            {s.Digest, ct.SampleDigest},
		"hostname":          {s.Hostname, "web"},
		"tag":               {s.Log.Tag, "container/web"},
		"userns":            {s.Userns, true},
		"id base":           {s.IDBase, uint32(1_000_000 + 3*65536)},
		"cpu":               {s.CPUMicro, int64(1500000)},
		"memory":            {s.MemoryMax, int64(256 << 20)},
		"backoff":           {s.Backoff, time.Second},
		"backoff max":       {s.BackoffMax, time.Minute},
		"stop timeout":      {s.StopTimeout, 10 * time.Second},
		"health":            {s.Health.Interval, 30 * time.Second},
		"host end":          {s.Net.HostEnd, "ct7"},
		"gateway":           {s.Net.Gateway4.String(), "192.0.2.1"},
		"prefix":            {s.Net.Prefix4, 24},
		"follows":           {s.Net.Follows, true},
		"zone":              {s.Net.Zone, "APPS"},
		"isolate":           {s.Net.Isolate, true},
		"sysctl":            {s.Sysctl["net.core.somaxconn"], "512"},
		"mount order":       {s.Mounts[0].Destination, "/data"},
		"env order":         {s.Env[0].Name, "A"},
		"file delivery":     {s.Env[0].Delivery, "file"},
		"value no delivery": {s.Env[1].Delivery, ""},
	}
	for name, c := range checks {
		if fmt.Sprint(c[0]) != fmt.Sprint(c[1]) {
			t.Errorf("%s: %v, want %v", name, c[0], c[1])
		}
	}
	if !strings.HasPrefix(s.Net.MAC, "02:") || s.Net.MAC != StableMAC(ctID) || StableMAC(ctID) == StableMAC(netID) {
		t.Errorf("mac %s", s.Net.MAC)
	}
}

// The registry's signature-policy and its keys' fingerprints go with the container, so a start can
// hold the image to them. With no registry row for the image's host nothing goes (the control).
func TestBuildCarriesTheRegistrysSignaturePolicy(t *testing.T) {
	key := ct.PublicKey.Example().Str()
	ctRow := [3]any{"/container", ctID, map[string]any{"name": "web", "image": "registry.example.org/apps/web:1@" + ct.SampleDigest}}
	with := cfg(t, ctRow, [3]any{"/container/registry", "", map[string]any{"name": "r", "host": "registry.example.org", "signature-policy": "require", "trusted-key": []string{key}}})
	row, _ := with.Row("/container", ctID)
	c, err := Build(with, row, IDs{})
	if err != nil {
		t.Fatal(err)
	}
	if c.SigPolicy != "require" || len(c.SigKeys) != 1 || c.SigKeys[0] != ct.KeyFingerprint(key) || c.SigKeys[0] == "" {
		t.Errorf("policy %q keys %v", c.SigPolicy, c.SigKeys)
	}
	without := cfg(t, ctRow)
	row, _ = without.Row("/container", ctID)
	if c, err := Build(without, row, IDs{}); err != nil || c.SigPolicy != "" || c.SigKeys != nil {
		t.Errorf("control: %v %q %v", err, c.SigPolicy, c.SigKeys)
	}
}

// A disabled dataset mount row is left out of the mounts but named as held, so its dataset is not
// treated as one whose row has gone. A tmpfs row that is disabled is not (it has no dataset); the enabled
// row is the control.
func TestBuildHoldsADisabledMountsDataset(t *testing.T) {
	const m1, m2, m3 = "01J00000000000000000000M01", "01J00000000000000000000M02", "01J00000000000000000000M03"
	c := cfg(t,
		[3]any{"/container", ctID, map[string]any{"name": "web", "image": "registry.example.org/apps/web:1@" + ct.SampleDigest}},
		[3]any{"/container/mount", m1, map[string]any{"container": ctID, "name": "on", "destination": "/on", "keep-on-remove": false}},
		[3]any{"/container/mount", m2, map[string]any{"container": ctID, "name": "off", "destination": "/off", "keep-on-remove": false, "disabled": true}},
		[3]any{"/container/mount", m3, map[string]any{"container": ctID, "name": "tmp", "destination": "/tmp2", "type": "tmpfs", "tmpfs-size": "1M", "disabled": true}},
	)
	row, _ := c.Row("/container", ctID)
	s, err := Build(c, row, IDs{Veth: 1, Userns: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Mounts) != 1 || s.Mounts[0].ID != m1 {
		t.Errorf("mounts %+v, want only the enabled row", s.Mounts)
	}
	if len(s.HeldVolumes) != 1 || s.HeldVolumes[0] != m2 {
		t.Errorf("held %v, want only the disabled dataset row %s", s.HeldVolumes, m2)
	}
}
