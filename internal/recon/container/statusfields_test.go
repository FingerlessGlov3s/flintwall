package container

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/container/ctl"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	ct "flintwall.org/flintwall/internal/schema/container"
)

// kernelOS is a fake OS that can read a bridge and the nft tables.
type kernelOS struct{ *fakeOS }

func (k kernelOS) BridgeState(br string) (int, []netip.Prefix, bool) {
	if br != "ctnet-apps" {
		return 0, nil, false
	}
	return 1500, []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24"), netip.MustParsePrefix("2001:db8:1::1/64"), netip.MustParsePrefix("fe80::1/64")}, true
}
func (k kernelOS) ForeignTables() ([]string, bool) { return []string{}, true }

// infoMgr answers the calls status makes, with a manager's own shapes.
type infoMgr struct {
	fakeMgr
	info    ctl.Info
	orphans []string
}

func (m *infoMgr) Call(r ctl.Request) (ctl.Response, error) {
	switch r.Op {
	case "info":
		b, _ := json.Marshal(m.info)
		return ctl.Response{OK: true, Result: b}, nil
	case "orphans":
		b, _ := json.Marshal(m.orphans)
		return ctl.Response{OK: true, Result: b}, nil
	}
	return m.fakeMgr.Call(r)
}

const (
	mntID = "01J00000000000000000000MNT"
	imgID = "01J00000000000000000000IMG"
	envID = "01J00000000000000000000ENV"
	regID = "01J0000000000000000000RG01"
)

// statusFixture is a running container with a network, a dataset mount, a secret, an image and a registry,
// on a subsystem whose manager and kernel answer as a box's would.
func statusFixture(t *testing.T) (*Subsystem, *schema.Effective, *infoMgr) {
	t.Helper()
	reg, _ := all.Registry()
	cfg := netCfg(t, "2001:db8:1::10")
	b := cfg.Edit()
	put := func(path, id string, f map[string]any) {
		r := schema.NewRow(id, "")
		if reg.Object(path).Kind == schema.Singleton {
			r = schema.NewRow(schema.SingletonID, "")
		}
		for k, v := range f {
			if ss, ok := v.([]string); ok {
				as := []any{}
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
	put(ct.SettingsPath, "", map[string]any{"disabled": false})
	put(ct.MountPath, mntID, map[string]any{"container": ctID, "name": "data", "destination": "/data", "quota": "1G"})
	put(ct.EnvPath, envID, map[string]any{"container": ctID, "name": "TOKEN", "secret": sref})
	put(ct.ImagePath, imgID, map[string]any{"digest": ct.SampleDigest, "reference": "registry.example.org/apps/web:1"})
	put(ct.RegistryPath, regID, map[string]any{"name": "r", "host": "registry.example.org", "signature-policy": "warn",
		"trusted-key": []string{ct.PublicKey.Example().Str()}, "password": sref})
	e := &schema.Effective{Registry: reg, Config: b.Done(), IDs: map[schema.PoolName]map[string]uint32{}}

	s, o, _ := setup()
	o.running = true
	for f, v := range map[string]string{"cgroup.procs": "4200\n", "cpu.stat": "usage_usec 5\nthrottled_usec 1\n", "memory.current": "100\n", "memory.peak": "200\n",
		"memory.max": "max\n", "memory.events": "oom_kill 0\n", "pids.current": "3\n", "io.stat": "8:0 rbytes=1 wbytes=2\n"} {
		o.cgroup[ctID+"/"+f] = v
	}
	o.proc = map[string]string{
		"4200/status": "NSpid:\t4200\t1\nCapEff:\t0000000000000400\nCapBnd:\t0000000000000400\nNoNewPrivs:\t1\nSeccomp:\t2\n",
		"4200/net/dev": "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n" +
			"    lo:       0       0    0    0    0     0          0         0        0       0    0    0    0     0       0          0\n" +
			"  eth0:    1234      10    0    0    0     0          0         0     5678      12    0    0    0     0       0          0\n",
		"4200/net/fib_trie": "Main:\n  +-- 0.0.0.0/0 3 0 5\n     |-- 192.0.2.10\n        /32 host LOCAL\n",
		"4200/net/if_inet6": "20010db8000100000000000000000010 02 40 00 80   eth0\nfe800000000000000000000000000010 02 40 20 80   eth0\n00000000000000000000000000000001 01 80 10 80       lo\n",
	}
	// The Local table is the second one in the file.
	o.proc["4200/net/fib_trie"] = "Local:\n  +-- 127.0.0.0/8 2 0 2\n     |-- 127.0.0.1\n        /32 host LOCAL\n  +-- 192.0.2.0/24 2 0 2\n     |-- 192.0.2.10\n        /32 host LOCAL\n     |-- 192.0.2.255\n        /32 link BROADCAST\n"
	s.o.OS = kernelOS{o}
	m := &infoMgr{info: ctl.Info{Pool: "zroot/c", CrunVersion: "crun version 1.0", SeccompHash: strings.Repeat("e", 64), PoolUsed: 4096,
		Used: map[string]int64{"ct/" + ctID + "/root": 100, "ct/" + ctID + "/vol/" + mntID: 300, "image/" + strings.TrimPrefix(ct.SampleDigest, "sha256:"): 900},
		Images: map[string]ctl.ImageInfo{ct.SampleDigest: {State: "ready", Reference: "registry.example.org/apps/web:1", PlatformDigest: "sha256:" + strings.Repeat("9", 64),
			Size: 10, Unpacked: 20, Architecture: "amd64", Signature: "unsigned", PulledAt: time.Unix(1000, 0), Dropped: map[string]int{"security.capability": 1},
			Config: map[string]any{"cmd": []string{"/bin/web"}}}}},
		orphans: []string{"zroot/c/ct/gone/vol/m9"}}
	m.statuses = []ctl.Status{{ID: ctID, State: "running", Digest: ct.SampleDigest, HostEnd: "ctveth1", StartedAt: time.Unix(1000, 0)}}
	s.o.Manager = m
	s.o.Secrets = secrets{sref: "s3cret"}
	return s, e, m
}

// Fields a status read fills only when something is true that the fixture is not: each is listed with when,
// and the test checks the fixture really leaves it unfilled, so the list can't hide a field that is built.
var conditional = map[string]string{
	"/container:update-available":         "update-policy notify or auto, and the tag names another digest",
	"/container:update-check-error":       "update-policy notify or auto, and the last check failed",
	"/container:update-health-wait-until": "update-policy auto, with an update under watch",
	"/container:update-reverted":          "update-policy auto reverted an update",
	"/container/image:last-error":         "a pull, load or check of the image failed, and none has worked since (TestRegistryAndImageTracking)",
	"/container/registry:last-contact":    "a call to the registry has worked (TestRegistryAndImageTracking)",
	"/container/registry:last-error":      "a call to the registry failed, and none has worked since (TestRegistryAndImageTracking)",
	"/container/registry:pull-limit":      "the registry's test answered with rate-limit headers (TestRegistryAndImageTracking)",
}

// Every status field an object declares is filled by something. The fields were declared in the
// schema and listed as built in the catalogue with nothing behind them, and nothing failed. A declared field
// that a status read of a fully set up row does not carry, and that conditional does not explain, fails here.
func TestEveryDeclaredStatusFieldIsFilled(t *testing.T) {
	s, e, _ := statusFixture(t)
	reg, _ := all.Registry()
	for _, path := range s.StatusPaths() {
		rows := e.Rows(path)
		if len(rows) == 0 {
			t.Errorf("%s: the fixture has no row", path)
			continue
		}
		got, err := s.Status(context.Background(), rows[0])
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		var missing []string
		for _, f := range reg.Object(path).Status {
			_, filled := got[f.Name]
			why, excused := conditional[path+":"+f.Name]
			switch {
			case !filled && !excused:
				missing = append(missing, f.Name)
			case filled && excused:
				t.Errorf("%s: %s is filled, so it is not conditional any more (%s)", path, f.Name, why)
			}
		}
		sort.Strings(missing)
		if len(missing) > 0 {
			t.Errorf("%s declares status fields that nothing fills: %s", path, strings.Join(missing, ", "))
		}
		// And nothing is filled that isn't declared, which the API would drop.
		for k := range got {
			if !slices.ContainsFunc(reg.Object(path).Status, func(f schema.StatusField) bool { return f.Name == k }) {
				t.Errorf("%s: %s is filled and not declared", path, k)
			}
		}
	}
}

// The values are the kernel's and the manager's, read for the right row: a container's own counters and
// addresses from its namespace, a mount's dataset by its ids, and an image's record by its digest. The
// control is a row of another container, whose numbers are not these.
func TestStatusFieldsCarryWhatWasRead(t *testing.T) {
	s, e, _ := statusFixture(t)
	status := func(path, id string) map[string]any {
		row, ok := e.Row(path, id)
		if !ok {
			t.Fatalf("%s %s: no row", path, id)
		}
		out, err := s.Status(context.Background(), row)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	c := status(ct.Path, ctID)
	for k, want := range map[string]any{"rx-bytes": int64(1234), "tx-bytes": int64(5678), "address": "192.0.2.10", "root-used": int64(100),
		"network-name": "apps", "zone": "APPS", "image-signature": "unsigned"} {
		if fmt.Sprint(c[k]) != fmt.Sprint(want) {
			t.Errorf("container %s: %v, want %v", k, c[k], want)
		}
	}
	if a6 := fmt.Sprint(c["address6"]); !strings.Contains(a6, "2001:db8:1::10/64") || !strings.Contains(a6, "fe80::10/64") || strings.Contains(a6, "::1/128") {
		t.Errorf("address6 %q: eth0's addresses only, as the kernel lists them", a6)
	}
	m := status(ct.MountPath, mntID)
	if m["dataset"] != "zroot/c/ct/"+ctID+"/vol/"+mntID || fmt.Sprint(m["used"]) != "300" || fmt.Sprint(m["quota-used-percent"]) != "0" {
		t.Errorf("mount %v", m)
	}
	img := status(ct.ImagePath, imgID)
	if img["state"] != "ready" || fmt.Sprint(img["size-on-disk"]) != "900" || fmt.Sprint(img["used-by"]) != "[web]" || img["architecture"] != "amd64" {
		t.Errorf("image %v", img)
	}
	n := status(ct.NetworkPath, netID)
	if fmt.Sprint(n["gateway"]) != "[192.0.2.1/24]" || !strings.Contains(fmt.Sprint(n["gateway6"]), "fe80::1/64") || fmt.Sprint(n["mtu-effective"]) != "1500" ||
		!strings.Contains(fmt.Sprint(n["attached"]), "web") || !strings.Contains(fmt.Sprint(n["attached"]), "ctveth1") {
		t.Errorf("network %v", n)
	}
	if st := status(ct.SettingsPath, schema.SingletonID); fmt.Sprint(st["orphan-datasets"]) != "[zroot/c/ct/gone/vol/m9]" || fmt.Sprint(st["pool-used"]) != "4096" ||
		st["crun-version"] != "crun version 1.0" || fmt.Sprint(st["foreign-nft-table"]) != "[]" {
		t.Errorf("settings %v", st)
	}
	if v := status(ct.EnvPath, envID); v["secret-is-set"] != true {
		t.Errorf("env %v", v)
	}
	r := status(ct.RegistryPath, regID)
	if r["password-is-set"] != true || !strings.HasPrefix(fmt.Sprint(r["key-fingerprints"]), "[sha256:") {
		t.Errorf("registry %v", r)
	}
}

// A secret that is not there, an image the store does not hold and a manager that is not running read as
// what they are, never as a value that was not read.
func TestStatusFieldsSayWhenTheyCannotBeRead(t *testing.T) {
	s, e, m := statusFixture(t)
	s.o.Secrets = secrets{}
	envRow, _ := e.Row(ct.EnvPath, envID)
	if out, _ := s.Status(context.Background(), envRow); out["secret-is-set"] != false {
		t.Errorf("a secret with no value is set: %v", out)
	}
	delete(m.info.Images, ct.SampleDigest)
	s.ic.mu.Lock()
	s.ic.ok = false
	s.ic.mu.Unlock()
	imgRow, _ := e.Row(ct.ImagePath, imgID)
	if out, _ := s.Status(context.Background(), imgRow); out["state"] != "missing" || out["size"] != nil {
		t.Errorf("an image the store lacks: %v", out)
	}
	s.o.OS.(kernelOS).fakeOS.running = false
	if out, _ := s.Status(context.Background(), imgRow); out["state"] != nil {
		t.Errorf("with no manager the state is guessed: %v", out)
	}
}

// What the core saw of a registry and an image is shown, and a later success clears the error.
func TestRegistryAndImageTracking(t *testing.T) {
	s, e, _ := statusFixture(t)
	s.noteRegistry("registry.example.org", errors.New("connection refused"), "")
	s.noteImage("registry.example.org/apps/web:1", errors.New("manifest unknown"))
	reg, _ := e.Row(ct.RegistryPath, regID)
	img, _ := e.Row(ct.ImagePath, imgID)
	r, _ := s.Status(context.Background(), reg)
	i, _ := s.Status(context.Background(), img)
	if r["last-error"] != "connection refused" || r["last-contact"] != nil || i["last-error"] != "manifest unknown" {
		t.Errorf("failures: %v %v", r, i)
	}
	s.noteRegistry("registry.example.org", nil, "100;w=21600")
	s.noteImage("registry.example.org/apps/web:1", nil)
	r, _ = s.Status(context.Background(), reg)
	i, _ = s.Status(context.Background(), img)
	if r["last-error"] != nil || r["last-contact"] == nil || r["pull-limit"] != "100;w=21600" || i["last-error"] != nil {
		t.Errorf("after a success: %v %v", r, i)
	}
}

func TestNetworkFileParsers(t *testing.T) {
	if rx, tx, ok := ifaceBytes("  eth0: 5 1 0 0 0 0 0 0 7 1 0 0 0 0 0 0\n", "eth0"); !ok || rx != 5 || tx != 7 {
		t.Errorf("%d %d %v", rx, tx, ok)
	}
	if _, _, ok := ifaceBytes("  lo: 5 1 0 0 0 0 0 0 7 1\n", "eth0"); ok {
		t.Error("another interface's counters")
	}
	if got := fibLocal("Main:\n |-- 10.0.0.1\n   /32 host LOCAL\nLocal:\n |-- 127.0.0.1\n   /32 host LOCAL\n |-- 198.51.100.7\n   /32 host LOCAL\n |-- 198.51.100.255\n   /32 link BROADCAST\n"); fmt.Sprint(got) != "[198.51.100.7]" {
		t.Errorf("%v", got)
	}
	if got := ifInet6("2001 0db8\nbad line\n20010db8000000000000000000000001 02 40 00 80   eth0\n", "eth0"); fmt.Sprint(got) != "[2001:db8::1/64]" {
		t.Errorf("%v", got)
	}
	if got := foreignTables("table inet flintwall\ntable ip flintwall_ct\ntable ip6 other\ntable ip kube-proxy\n"); fmt.Sprint(got) != "[ip6 other ip kube-proxy]" {
		t.Errorf("%v", got)
	}
}

// A container whose image no longer meets its registry's signature policy raises an alarm, from the
// store's record and the policy as it is now. The controls: the same image under warn, and one signed by a
// key the registry still trusts, raise none.
func TestImageThatNoLongerMeetsThePolicyRaisesAnAlarm(t *testing.T) {
	s, e, m := statusFixture(t)
	reg, _ := all.Registry()
	set := func(policy string, keys ...string) *schema.Config {
		row, _ := e.Config.Row(ct.RegistryPath, regID)
		pv, _ := reg.Object(ct.RegistryPath).Field("signature-policy").Type.Normalize(policy)
		items := []any{}
		for _, k := range keys {
			items = append(items, k)
		}
		kv, err := reg.Object(ct.RegistryPath).Field("trusted-key").Type.Normalize(items)
		if err != nil {
			t.Fatal(err)
		}
		b := e.Config.Edit()
		b.Put(ct.RegistryPath, row.With("signature-policy", pv).With("trusted-key", kv))
		return b.Done()
	}
	key := ct.PublicKey.Example().Str()
	if a := s.imageAlerts(set("warn", key)); len(a) != 0 {
		t.Errorf("control: under warn %v", a)
	}
	a := s.imageAlerts(set("require", key))
	if len(a) != 1 || a[0].id != ctID || !strings.Contains(a[0].why, "E-CT-11") {
		t.Errorf("an unsigned image under require: %v", a)
	}
	ii := m.info.Images[ct.SampleDigest]
	ii.Signature, ii.SignedBy = "verified", ct.KeyFingerprint(key)
	m.info.Images[ct.SampleDigest] = ii
	s.ic.mu.Lock()
	s.ic.ok = false
	s.ic.mu.Unlock()
	if a := s.imageAlerts(set("require", key)); len(a) != 0 {
		t.Errorf("control: signed by a trusted key: %v", a)
	}
	// require with no key at all is refused at commit (E-CT-70); a signer that is no longer trusted is the same
	// state reached by removing the keys.
	if a := s.imageAlerts(set("require")); len(a) != 1 {
		t.Errorf("a signer no longer trusted: %v", a)
	}
}

// The destroy action takes the orphan's exact name to the manager, and refuses to send nothing.
func TestMountDestroyActionAsksTheManager(t *testing.T) {
	s, _, m := statusFixture(t)
	if _, err := s.Action(context.Background(), ct.MountPath, "destroy", nil, "", map[string]any{"dataset": ""}); err == nil {
		t.Error("destroy with no dataset")
	}
	out, err := s.Action(context.Background(), ct.MountPath, "destroy", nil, "", map[string]any{"dataset": "zroot/c/ct/gone/vol/m9"})
	if err != nil || out["destroyed-dataset"] != "zroot/c/ct/gone/vol/m9" {
		t.Fatalf("%v %v", out, err)
	}
	if !slices.Contains(m.reqs, "destroy-orphan0") {
		t.Errorf("the manager was not asked: %v", m.reqs)
	}
}
