package commit_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/addon/manifest"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/schema"
	fw "flintwall.org/flintwall/internal/schema/firewall"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// A test addon whose config row grants it a tunnel's address and routes through that tunnel, as
// vpn-manager's grants a WireGuard tunnel's key and peers on it.
const vpnManifest = `{"name":"vpn","version":"1.0.0","api-version":1,"publisher":"flintwall","description":"Test",
"processes":[{"name":"main","binary":"bin/x86_64/vpn"}],
"capabilities":{"claims":[{"path":"/test/tunnel","fields":["address"]}],"publish":["/test/route"]},
"objects":[{"path":"","kind":"singleton","title":"VPN","help":"The provider login.",
 "fields":[{"name":"username","type":"string","help":"Name."},{"name":"password","type":"secret","help":"The login's password."}]},
 {"path":"tunnel","kind":"collection","key":"name","title":"Tunnels","help":"Managed tunnels.",
 "fields":[{"name":"name","type":"label","required":true,"help":"Name."},
           {"name":"interface","type":"ref","ref":"/test/tunnel","required":true,"help":"The tunnel."},
           {"name":"token","type":"secret","help":"The provider's token."}],
 "grants":[{"from":"interface","fields":["address"]},{"from":"interface","publish":"/test/route","scope":"via"}]}]}`

func addonBox(t *testing.T, row F) (*testbox.Box, commit.Actor, map[string]string) {
	t.Helper()
	m, err := manifest.Parse([]byte(vpnManifest))
	if err != nil {
		t.Fatal(err)
	}
	objs, err := m.SchemaObjects()
	if err != nil {
		t.Fatal(err)
	}
	b := testbox.NewWith(t, testbox.With{Objects: append([]*schema.Object{&system.Addon}, objs...)})
	a := b.Session("alice")
	ids := b.Base(a)
	c := b.Candidate(a)
	ids["tun1"] = b.Add(a, c, fake.Tunnel.Path, F{"name": "tun1", "parent": "wan0"})
	f := F{"name": "vpn", "disabled": false}
	for k, v := range row {
		f[k] = v
	}
	ids["addon"] = b.Add(a, c, system.AddonPath, f)
	ids["grant"] = b.Add(a, c, "/addon/vpn/tunnel", F{"name": "t0", "interface": "tun0"})
	b.MustApply(a, c)
	return b, a, ids
}

var vpn = commit.Actor{User: "addon:vpn", Via: "api", Owner: "addon:vpn", Perms: commit.AllPerms()}

func kind(err error) commit.ErrorKind {
	var ce *commit.Error
	if errors.As(err, &ce) {
		return ce.Kind
	}
	return -1
}

func TestAddonWritesWithRevisions(t *testing.T) {
	b, _, _ := addonBox(t, nil)
	res, err := b.Engine.ManagedWrite(bg, vpn, fake.Tunnel.Path, "tun0", F{"address": "2001:db8::5/64"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Revision != 1 || tunnelAddress(t, b) != "2001:db8::5/64" {
		t.Fatalf("revision %d, address %q", res.Revision, tunnelAddress(t, b))
	}
	stale := int64(0)
	if _, err := b.Engine.ManagedWriteIf(bg, vpn, fake.Tunnel.Path, "tun0", F{"address": "2001:db8::6/64"}, &stale); kind(err) != commit.ErrConflict {
		t.Fatalf("a write from a stale revision: %v", err)
	}
	cur := int64(1)
	if res, err := b.Engine.ManagedWriteIf(bg, vpn, fake.Tunnel.Path, "tun0", F{"address": "2001:db8::6/64"}, &cur); err != nil || res.Revision != 2 {
		t.Fatalf("a write from the current revision: %v", err)
	}
	// The grant is on tun0 alone.
	if _, err := b.Engine.ManagedWrite(bg, vpn, fake.Tunnel.Path, "tun1", F{"address": "2001:db8::7/64"}); err == nil {
		t.Fatal("wrote a tunnel it wasn't granted")
	}
}

func TestAddonPublishIsScopedToItsGrant(t *testing.T) {
	b, _, _ := addonBox(t, nil)
	if _, err := b.Engine.ManagedPublish(bg, vpn, fake.Route.Path, F{"dst": "2001:db8:9::/48", "via": "tun1"}); kind(err) != commit.ErrForbidden {
		t.Fatalf("published a route through a tunnel it wasn't granted: %v", err)
	}
	if _, err := b.Engine.ManagedPublish(bg, vpn, fake.Route.Path, F{"dst": "2001:db8:9::/48", "via": "tun0"}); err != nil {
		t.Fatalf("the control, through its own tunnel: %v", err)
	}
}

func TestAddonDisableClearsOrHolds(t *testing.T) {
	for _, keep := range []bool{false, true} {
		release := "clear"
		if keep {
			release = "keep"
		}
		t.Run(release, func(t *testing.T) {
			b, a, ids := addonBox(t, F{"on-release": release})
			if _, err := b.Engine.ManagedWrite(bg, vpn, fake.Tunnel.Path, "tun0", F{"address": "2001:db8::5/64"}); err != nil {
				t.Fatal(err)
			}
			if _, err := b.Engine.ManagedPublish(bg, vpn, fake.Route.Path, F{"dst": "2001:db8:9::/48", "via": "tun0"}); err != nil {
				t.Fatal(err)
			}
			c := b.Candidate(a)
			b.Set(a, c, system.AddonPath, ids["addon"], F{"disabled": true})
			b.MustApply(a, c)
			addr := tunnelAddress(t, b)
			if keep && addr != "2001:db8::5/64" || !keep && addr != "" {
				t.Fatalf("on-release=%s: the address after disable is %q", release, addr)
			}
			if _, ok := b.Kernel.Object("route/2001:db8:9::/48"); ok {
				t.Fatal("a published route outlived its addon's disable (R-55)")
			}
			if _, ok := b.Kernel.Object("route/2001:db8:1::/48"); !ok {
				t.Fatal("the control: the operator's own route went too")
			}
			if _, err := b.Engine.ManagedWrite(bg, vpn, fake.Tunnel.Path, "tun0", F{"address": "2001:db8::8/64"}); err == nil {
				t.Fatal("a disabled addon wrote")
			}
			// Uninstall's clearing: everything goes, whatever on-release says.
			if _, err := b.Engine.ManagedClearOwner(bg, commit.System, "addon:vpn"); err != nil {
				t.Fatal(err)
			}
			if got := tunnelAddress(t, b); got != "" {
				t.Fatalf("after clearing, the address is %q", got)
			}
		})
	}
}

func TestAddonWriteRateAndMaxPublished(t *testing.T) {
	b, _, _ := addonBox(t, F{"write-rate": 1, "write-burst": 2, "max-published": 1})
	for i, addr := range []string{"2001:db8::5/64", "2001:db8::6/64"} {
		if _, err := b.Engine.ManagedWrite(bg, vpn, fake.Tunnel.Path, "tun0", F{"address": addr}); err != nil {
			t.Fatalf("write %d within the burst: %v", i, err)
		}
	}
	if _, err := b.Engine.ManagedWrite(bg, vpn, fake.Tunnel.Path, "tun0", F{"address": "2001:db8::7/64"}); kind(err) != commit.ErrRateLimited {
		t.Fatalf("a third write at once: %v", err)
	}
	if b.Engine.AddonWritesRefused("vpn") != 1 {
		t.Fatal("the refusal wasn't counted")
	}
	b.Clock.Advance(2e9)
	if _, err := b.Engine.ManagedPublish(bg, vpn, fake.Route.Path, F{"dst": "2001:db8:9::/48", "via": "tun0"}); err != nil {
		t.Fatalf("after the bucket refilled: %v", err)
	}
	if _, err := b.Engine.ManagedPublish(bg, vpn, fake.Route.Path, F{"dst": "2001:db8:a::/48", "via": "tun0"}); kind(err) != commit.ErrConflict {
		t.Fatalf("past max-published: %v", err)
	}
}

// An addon reads its own secrets, and no one else's: the operator's key on the very tunnel its row
// grants it is refused, beside the control of its own row's token.
func TestAddonReadsOnlyItsOwnSecrets(t *testing.T) {
	b, a, _ := addonBox(t, nil)
	c := b.Candidate(a)
	b.Set(a, c, "/addon/vpn/tunnel", "t0", F{"token": "not-a-real-token"})
	b.Set(a, c, fake.Tunnel.Path, "tun0", F{"peer-key": "not-a-real-key"})
	b.MustApply(a, c)
	if v, err := b.Engine.AddonSecret("addon:vpn", "/addon/vpn/tunnel", "t0", "token"); err != nil || string(v) != "not-a-real-token" {
		t.Fatalf("its own token: %q %v", v, err)
	}
	if v, err := b.Engine.AddonSecret("addon:vpn", fake.Tunnel.Path, "tun0", "peer-key"); err == nil {
		t.Fatalf("the operator's key reached the addon: %q", v)
	}
	if v, err := b.Engine.AddonSecret("addon:other", "/addon/vpn/tunnel", "t0", "token"); err == nil {
		t.Fatalf("another addon read vpn's token: %q", v)
	}
	if _, err := b.Engine.AddonSecret("addon:vpn", "/addon/vpn/tunnel", "t0", "name"); err == nil {
		t.Fatal("a field that isn't a secret was read as one")
	}
}

// A-782: a secret of the addon's own singleton, /addon/<name> itself, such as a provider login's
// password, is the addon's to read, by the empty selector or the singleton's id; another addon's
// read of it is refused, and so is a field that isn't a secret.
func TestAddonReadsItsSingletonSecret(t *testing.T) {
	b, a, _ := addonBox(t, nil)
	c := b.Candidate(a)
	b.Set(a, c, "/addon/vpn", "", F{"username": "lab-user", "password": "not-a-real-password"})
	b.MustApply(a, c)
	for _, sel := range []string{"", schema.SingletonID} {
		if v, err := b.Engine.AddonSecret("addon:vpn", "/addon/vpn", sel, "password"); err != nil || string(v) != "not-a-real-password" {
			t.Fatalf("its own singleton's password, selector %q: %q %v", sel, v, err)
		}
	}
	if v, err := b.Engine.AddonSecret("addon:other", "/addon/vpn", "", "password"); err == nil {
		t.Fatalf("another addon read vpn's password: %q", v)
	}
	if _, err := b.Engine.AddonSecret("addon:vpn", "/addon/vpn", "", "username"); err == nil {
		t.Fatal("a field that isn't a secret was read as one")
	}
	// A name that only starts like the addon's is another addon.
	if _, err := b.Engine.AddonSecret("addon:vp", "/addon/vpn", "", "password"); err == nil {
		t.Fatal("addon vp read addon vpn's singleton")
	}
}

// A-333 through the managed layer: an addon granted one port map publishes mappings into it alone,
// and two mappings for one port are refused rather than reaching nft.
const pmManifest = `{"name":"pm","version":"1.0.0","api-version":1,"publisher":"flintwall","description":"Test",
"processes":[{"name":"main","binary":"bin/x86_64/pm"}],
"capabilities":{"publish":["/firewall/port-map/entry"]},
"objects":[{"path":"map","kind":"collection","key":"name","title":"Maps","help":"Maps it fills.",
 "fields":[{"name":"name","type":"label","required":true,"help":"Name."},
           {"name":"port-map","type":"ref","ref":"/firewall/port-map","required":true,"help":"The map."}],
 "grants":[{"from":"port-map","publish":"/firewall/port-map/entry","scope":"map"}]}]}`

func TestAddonPublishesIntoItsPortMapAlone(t *testing.T) {
	m, err := manifest.Parse([]byte(pmManifest))
	if err != nil {
		t.Fatal(err)
	}
	objs, err := m.SchemaObjects()
	if err != nil {
		t.Fatal(err)
	}
	b := testbox.NewWith(t, testbox.With{Objects: append([]*schema.Object{&system.Addon, &fw.PortMap, &fw.PortMapEntry}, objs...)})
	a := b.Session("alice")
	b.Base(a)
	c := b.Candidate(a)
	b.Add(a, c, fw.PortMapPath, F{"name": "upnp"})
	b.Add(a, c, fw.PortMapPath, F{"name": "other"})
	b.Add(a, c, system.AddonPath, F{"name": "pm", "disabled": false})
	b.Add(a, c, "/addon/pm/map", F{"name": "m0", "port-map": "upnp"})
	b.MustApply(a, c)
	pm := commit.Actor{User: "addon:pm", Via: "api", Owner: "addon:pm", Perms: commit.AllPerms()}
	entry := func(mp string, port int, to string) F {
		return F{"map": mp, "protocol": "tcp", "external-port": port, "to-address": to}
	}
	if _, err := b.Engine.ManagedPublish(bg, pm, fw.PortMapEntryPath, entry("other", 5000, "192.0.2.10")); kind(err) != commit.ErrForbidden {
		t.Fatalf("published into a map it wasn't granted: %v", err)
	}
	if _, err := b.Engine.ManagedPublish(bg, pm, fw.PortMapEntryPath, entry("upnp", 5000, "192.0.2.10")); err != nil {
		t.Fatalf("the control, into its own map: %v", err)
	}
	if _, err := b.Engine.ManagedPublish(bg, pm, fw.PortMapEntryPath, entry("upnp", 5000, "192.0.2.11")); kind(err) != commit.ErrInvalid {
		t.Fatalf("a second mapping of tcp 5000: %v", err)
	}
	if _, err := b.Engine.ManagedPublish(bg, pm, fw.PortMapEntryPath, entry("upnp", 5001, "192.0.2.11")); err != nil {
		t.Fatalf("the control, another port: %v", err)
	}
	if _, err := b.Engine.ManagedPublish(bg, pm, fw.PortMapEntryPath, entry("upnp", 5002, "2001:db8::11")); err != nil {
		t.Fatalf("an IPv6 pinhole: %v", err)
	}
}

// T-SAFE-6 for addons: safe mode's revert puts back the operator's commits, and leaves what an
// addon holds as it is, both a claimed value and published rows, including those it changed after
// safe mode went on. The control is the operator's MTU, which reverts.
func TestSafeModeLeavesAnAddonsState(t *testing.T) {
	b, a, _ := addonBox(t, nil)
	if _, err := b.Engine.ManagedWrite(bg, vpn, fake.Tunnel.Path, "tun0", F{"address": "2001:db8::5/64"}); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Engine.ManagedPublish(bg, vpn, fake.Route.Path, F{"dst": "2001:db8:9::/48", "via": "tun0"}); err != nil {
		t.Fatal(err)
	}
	on(t, b, a)
	setMTU(t, b, a, 1400)
	if _, err := b.Engine.ManagedWrite(bg, vpn, fake.Tunnel.Path, "tun0", F{"address": "2001:db8::6/64"}); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Engine.ManagedPublish(bg, vpn, fake.Route.Path, F{"dst": "198.51.100.0/24", "via": "tun0"}); err != nil {
		t.Fatal(err)
	}
	b.Clock.Advance(grace + time.Second)
	b.Engine.Tick(bg)
	if got := mtuOf(t, b, "wan0"); got != "1500" {
		t.Fatalf("the control: the operator's commit should have reverted: %s", got)
	}
	if got := tunnelAddress(t, b); got != "2001:db8::6/64" {
		t.Errorf("safe mode reverted the addon's claimed value: %q", got)
	}
	for _, r := range []string{"route/2001:db8:9::/48", "route/198.51.100.0/24"} {
		if _, ok := b.Kernel.Object(r); !ok {
			t.Errorf("safe mode took the addon's published %s", r)
		}
	}
}

// A-783: a row an addon published has a status read like a configured row's, by its id, as the
// addon reads its own peer's handshake; an id that's nowhere is still not found, beside it.
func TestPublishedRowHasStatus(t *testing.T) {
	b, _, _ := addonBox(t, nil)
	res, err := b.Engine.ManagedPublish(bg, vpn, fake.Route.Path, F{"dst": "2001:db8:9::/48", "via": "tun0"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Engine.RowStatus(bg, vpn, fake.Route.Path, res.ID); err != nil {
		t.Fatalf("the published row's status: %v", err)
	}
	if _, err := b.Engine.RowStatus(bg, vpn, fake.Route.Path, "01NOSUCHROW0000000000000000"); kind(err) != commit.ErrNotFound {
		t.Fatalf("a row that's nowhere: %v", err)
	}
}

// pmBox is a box with port-mapping-like addons by name, each granted a map of its own, and any
// ports declared as an installed addon's manifest declares them (A-2491).
func pmBox(t *testing.T, names []string, listens map[string][]schema.Listener) (*testbox.Box, commit.Actor) {
	t.Helper()
	objs := []*schema.Object{&system.Addon, &fw.PortMap, &fw.PortMapEntry}
	for _, n := range names {
		m, err := manifest.Parse([]byte(strings.ReplaceAll(pmManifest, `"name":"pm"`, `"name":"`+n+`"`)))
		if err != nil {
			t.Fatal(err)
		}
		o, err := m.SchemaObjects()
		if err != nil {
			t.Fatal(err)
		}
		objs = append(objs, o...)
	}
	b := testbox.NewWith(t, testbox.With{Objects: objs, Listeners: listens})
	a := b.Session("alice")
	b.Base(a)
	c := b.Candidate(a)
	for _, n := range names {
		b.Add(a, c, fw.PortMapPath, F{"name": "map-" + n})
		b.Add(a, c, system.AddonPath, F{"name": n, "disabled": false})
		b.Add(a, c, "/addon/"+n+"/map", F{"name": "m0", "port-map": "map-" + n})
	}
	b.MustApply(a, c)
	return b, a
}

func addonActor(n string) commit.Actor {
	return commit.Actor{User: "addon:" + n, Via: "api", Owner: "addon:" + n, Perms: commit.AllPerms()}
}

func pmEntryRow(mp, proto string, port int, to string) F {
	return F{"map": mp, "protocol": proto, "external-port": port, "to-address": to}
}

// A-2490: what an addon is told it has published is its own and only its own. Two addons publish, an
// IPv4 mapping and an IPv6 pinhole each; each sees its two (the control) and none of the other's.
func TestAddonPublishedIsTheCallersOnly(t *testing.T) {
	b, _ := pmBox(t, []string{"pma", "pmb"}, nil)
	ids := map[string][]string{}
	for _, n := range []string{"pma", "pmb"} {
		for _, e := range []F{pmEntryRow("map-"+n, "tcp", 5000, "192.0.2.10"), pmEntryRow("map-"+n, "tcp", 5001, "2001:db8::10")} {
			res, err := b.Engine.ManagedPublish(bg, addonActor(n), fw.PortMapEntryPath, e)
			if err != nil {
				t.Fatalf("%s: %v", n, err)
			}
			ids[n] = append(ids[n], res.ID)
		}
	}
	for n, other := range map[string]string{"pma": "pmb", "pmb": "pma"} {
		got, err := b.Engine.AddonPublished("addon:"+n, fw.PortMapEntryPath)
		if err != nil || len(got) != 2 {
			t.Fatalf("%s's own entries: %v %v", n, got, err)
		}
		for _, id := range got {
			if !slices.Contains(ids[n], id) || slices.Contains(ids[other], id) {
				t.Errorf("%s was given %s, which isn't its own", n, id)
			}
		}
	}
	// Not under another path, and not for an owner that isn't an addon (an operator or user).
	if got, _ := b.Engine.AddonPublished("addon:pma", fw.PortMapPath); len(got) != 0 {
		t.Errorf("an object it never published under: %v", got)
	}
	if _, err := b.Engine.AddonPublished("alice", fw.PortMapEntryPath); err == nil {
		t.Error("a user asked for an addon's published rows")
	}
	// What an addon withdrew is gone from its list, the other's stays.
	if _, err := b.Engine.ManagedRemove(bg, addonActor("pma"), fw.PortMapEntryPath, ids["pma"][0]); err != nil {
		t.Fatal(err)
	}
	if got, _ := b.Engine.AddonPublished("addon:pma", fw.PortMapEntryPath); len(got) != 1 || got[0] != ids["pma"][1] {
		t.Errorf("after a withdraw: %v", got)
	}
	if got, _ := b.Engine.AddonPublished("addon:pmb", fw.PortMapEntryPath); len(got) != 2 {
		t.Errorf("the other addon's list changed: %v", got)
	}
}

// A-2491: through the managed layer and through the operator's commit, the core refuses an entry on a
// port an enabled addon's manifest declares, in both families; another port is the control, and the
// same port is allowed once the addon is off, as a declaration of an addon that isn't running holds
// nothing.
func TestPortMapRefusesAnAddonsDeclaredPort(t *testing.T) {
	declared := map[string][]schema.Listener{"addon:pmz": {{Proto: "udp", Port: 5351}}}
	b, a := pmBox(t, []string{"pma", "pmz"}, declared)
	for _, to := range []string{"192.0.2.10", "2001:db8::10"} {
		if _, err := b.Engine.ManagedPublish(bg, addonActor("pma"), fw.PortMapEntryPath, pmEntryRow("map-pma", "udp", 5351, to)); kind(err) != commit.ErrInvalid {
			t.Errorf("published a declared port, %s: %v", to, err)
		}
		if _, err := b.Engine.ManagedPublish(bg, addonActor("pma"), fw.PortMapEntryPath, pmEntryRow("map-pma", "udp", 5352, to)); err != nil {
			t.Errorf("the control, another port, %s: %v", to, err)
		}
		if _, err := b.Engine.ManagedPublish(bg, addonActor("pma"), fw.PortMapEntryPath, pmEntryRow("map-pma", "tcp", 5351, to)); err != nil {
			t.Errorf("the control, the other protocol, %s: %v", to, err)
		}
	}
	c := b.Candidate(a)
	b.Add(a, c, fw.PortMapEntryPath, pmEntryRow(mapID(t, b, "map-pma"), "udp", 5351, "192.0.2.20"))
	if rep := b.Commit(a, c); rep.Status == commit.StatusApplied || !slices.ContainsFunc(rep.Problems, func(p schema.Problem) bool { return p.Code == "E-FW-56" }) {
		t.Errorf("an operator's entry on a declared port: %s %v", rep.Status, rep.Problems)
	}
	// Turn the declaring addon off: the same port is free.
	c = b.Candidate(a)
	b.Set(a, c, system.AddonPath, addonRowID(t, b, "pmz"), F{"disabled": true})
	b.Add(a, c, fw.PortMapEntryPath, pmEntryRow(mapID(t, b, "map-pma"), "udp", 5351, "192.0.2.20"))
	if rep := b.Commit(a, c); rep.Status != commit.StatusApplied {
		t.Errorf("the control, the addon off: %s %v", rep.Status, rep.Problems)
	}
}

func mapID(t *testing.T, b *testbox.Box, name string) string {
	t.Helper()
	_, cfg := b.Engine.Running()
	for _, r := range cfg.Rows(fw.PortMapPath) {
		if r.Get("name").Str() == name {
			return r.ID
		}
	}
	t.Fatalf("no map %s", name)
	return ""
}

func addonRowID(t *testing.T, b *testbox.Box, name string) string {
	t.Helper()
	_, cfg := b.Engine.Running()
	for _, r := range cfg.Rows(system.AddonPath) {
		if r.Get("name").Str() == name {
			return r.ID
		}
	}
	t.Fatalf("no addon %s", name)
	return ""
}

// A-2491, the other direction through a real commit: with an operator's entries already on a port a
// disabled addon declares, enabling the addon is refused as E-FW-56 on each entry (IPv4 and IPv6),
// naming the port, the map and the addon, and nothing is applied. Entries on another port are the
// control: the same commit applies.
func TestEnablingAnAddonMeetsExistingEntries(t *testing.T) {
	for _, port := range []struct {
		n       int
		refused bool
	}{{5351, true}, {5352, false}} {
		declared := map[string][]schema.Listener{"addon:pmz": {{Proto: "udp", Port: 5351}}}
		b, a := pmBox(t, []string{"pma", "pmz"}, declared)
		id := mapID(t, b, "map-pma")
		c := b.Candidate(a)
		b.Set(a, c, system.AddonPath, addonRowID(t, b, "pmz"), F{"disabled": true})
		b.Add(a, c, fw.PortMapEntryPath, pmEntryRow(id, "udp", port.n, "192.0.2.20"))
		b.Add(a, c, fw.PortMapEntryPath, pmEntryRow(id, "udp", port.n, "2001:db8::20"))
		if rep := b.Commit(a, c); rep.Status != commit.StatusApplied {
			t.Fatalf("port %d, the addon off: %s %v", port.n, rep.Status, rep.Problems)
		}
		c = b.Candidate(a)
		b.Set(a, c, system.AddonPath, addonRowID(t, b, "pmz"), F{"disabled": false})
		rep := b.Commit(a, c)
		n := 0
		for _, p := range rep.Problems {
			if p.Code == "E-FW-56" && strings.Contains(p.Message, "udp 5351") && strings.Contains(p.Message, "map-pma") && strings.Contains(p.Message, "addon pmz") {
				n++
			}
		}
		if port.refused && (rep.Status == commit.StatusApplied || n != 2) {
			t.Errorf("enabling over entries on the declared port: %s, %d matching problems: %v", rep.Status, n, rep.Problems)
		}
		if !port.refused && (rep.Status != commit.StatusApplied || n != 0) {
			t.Errorf("the control, entries on another port: %s %v", rep.Status, rep.Problems)
		}
	}
}

// A commit that points an installed addon at a row (a grant) is held to what the committer may
// write there. carol's group allows writing under /addon/ alone: her grant of tun1 is refused with E-PERM
// and the addon still cannot write tun1; the same grant by someone who may write the tunnel (and by
// alice, in the full group) is taken, and the addon's write then goes through. Her other write under
// /addon/ (no claim in it) is the control that the refusal is about the grant.
func TestAGrantIsHeldToTheCommittersWrite(t *testing.T) {
	for _, c := range []struct {
		name  string
		allow func(path, verb string) bool
		ok    bool
	}{
		{"only /addon/", func(path, verb string) bool {
			return verb == "read" || strings.HasPrefix(path, "/addon/") || path == "/system/addon"
		}, false},
		{"/addon/ and the tunnel", func(path, verb string) bool {
			return verb == "read" || strings.HasPrefix(path, "/addon/") || strings.HasPrefix(path, "/test/") || path == "/system/addon"
		}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			b, _, _ := addonBox(t, nil)
			carol := commit.Actor{User: "carol", Via: "api", Group: "ops", Perms: map[commit.Perm]bool{commit.PermRead: true, commit.PermWrite: true, commit.PermCommit: true},
				Allow: c.allow, AllowPlain: c.allow}
			// The control: a row of the addon that names the tunnel it already has the claim on commits for her either way.
			cand := b.Candidate(carol)
			b.Add(carol, cand, "/addon/vpn/tunnel", F{"name": "t2", "interface": "tun0"})
			if rep, err := b.Engine.Commit(bg, commit.Request{Actor: carol, Candidate: cand, Message: "test"}); err != nil || rep.Status != commit.StatusApplied {
				t.Fatalf("control, a second row naming the tunnel it already holds: %v %+v", err, rep)
			}
			cand = b.Candidate(carol)
			b.Add(carol, cand, "/addon/vpn/tunnel", F{"name": "t1", "interface": "tun1"})
			rep, err := b.Engine.Commit(bg, commit.Request{Actor: carol, Candidate: cand, Message: "test"})
			applied := err == nil && rep.Status == commit.StatusApplied
			if applied != c.ok {
				t.Fatalf("grant of tun1: applied=%v err=%v, want applied=%v", applied, err, c.ok)
			}
			if !c.ok {
				perm := false
				for _, p := range rep.Problems {
					perm = perm || p.Code == "E-PERM" && p.Path == "/test/tunnel"
				}
				if !perm {
					t.Errorf("the refusal isn't an E-PERM on the tunnel: %v %v", err, rep.Problems)
				}
				if _, err := b.Engine.ManagedWrite(bg, vpn, fake.Tunnel.Path, "tun1", F{"address": "2001:db8::7/64"}); err == nil {
					t.Error("the addon wrote a tunnel whose grant was refused")
				}
				return
			}
			if _, err := b.Engine.ManagedWrite(bg, vpn, fake.Tunnel.Path, "tun1", F{"address": "2001:db8::7/64"}); err != nil {
				t.Errorf("control: the addon's write on a granted tunnel: %v", err)
			}
		})
	}
}

// A-3970: a device's entry is on a port, and later the box's own listener comes to it (an addon
// that declares it is enabled). The operator's commit is not refused: the entry is ended, the report says
// so for each (IPv4 and IPv6), a dry run says it too without ending anything, and the entries on another
// port stay (the controls). An entry published after is refused as before.
func TestAListenerComingToAMappedPortEndsTheEntry(t *testing.T) {
	declared := map[string][]schema.Listener{"addon:pmz": {{Proto: "udp", Port: 5351}}}
	b, a := pmBox(t, []string{"pma", "pmz"}, declared)
	c := b.Candidate(a)
	b.Set(a, c, system.AddonPath, addonRowID(t, b, "pmz"), F{"disabled": true})
	if rep := b.Commit(a, c); rep.Status != commit.StatusApplied {
		t.Fatalf("the addon off: %s %v", rep.Status, rep.Problems)
	}
	for _, port := range []int{5351, 5352} {
		for _, to := range []string{"192.0.2.10", "2001:db8::10"} {
			if _, err := b.Engine.ManagedPublish(bg, addonActor("pma"), fw.PortMapEntryPath, pmEntryRow("map-pma", "udp", port, to)); err != nil {
				t.Fatalf("publish %d %s: %v", port, to, err)
			}
		}
	}
	if got, _ := b.Engine.AddonPublished("addon:pma", fw.PortMapEntryPath); len(got) != 4 {
		t.Fatalf("setup: %v", got)
	}
	ended := func(rep *commit.Report) int {
		n := 0
		for _, p := range rep.Problems {
			if p.Code == "N-PORTMAP-1" && p.Severity == schema.SevNotice && strings.Contains(p.Message, "udp 5351") {
				n++
			}
			if p.Code == "N-PORTMAP-1" && strings.Contains(p.Message, "5352") {
				t.Errorf("the control port is said to be ended: %s", p.Message)
			}
		}
		return n
	}
	c = b.Candidate(a)
	b.Set(a, c, system.AddonPath, addonRowID(t, b, "pmz"), F{"disabled": false})
	dry := b.Commit(a, c, func(r *commit.Request) { r.DryRun = true })
	if dry.Status == commit.StatusRejected || ended(dry) != 2 {
		t.Fatalf("dry run: %s, %d notices: %v", dry.Status, ended(dry), dry.Problems)
	}
	if got, _ := b.Engine.AddonPublished("addon:pma", fw.PortMapEntryPath); len(got) != 4 {
		t.Fatalf("a dry run ended entries: %v", got)
	}
	rep := b.Commit(a, c)
	if rep.Status != commit.StatusApplied || ended(rep) != 2 {
		t.Fatalf("the commit: %s, %d notices: %v", rep.Status, ended(rep), rep.Problems)
	}
	if got, _ := b.Engine.AddonPublished("addon:pma", fw.PortMapEntryPath); len(got) != 2 {
		t.Fatalf("after the commit: %v", got)
	}
	if _, err := b.Engine.ManagedPublish(bg, addonActor("pma"), fw.PortMapEntryPath, pmEntryRow("map-pma", "udp", 5351, "192.0.2.11")); kind(err) != commit.ErrInvalid {
		t.Errorf("a new entry on the port: %v", err)
	}
}

// An addon the core cannot read at a start is set aside, its objects carried, unread. What it
// published stays on record, as its claims are gone for now and not ended: after the restart the box still
// lists the addon's entries, IPv4 and IPv6, and they are back in the layer when a working version brings
// the objects again.
func TestASetAsideAddonsPublishedRowsAreKept(t *testing.T) {
	b, _ := pmBox(t, []string{"pma"}, nil)
	for _, to := range []string{"192.0.2.10", "2001:db8::10"} {
		if _, err := b.Engine.ManagedPublish(bg, addonActor("pma"), fw.PortMapEntryPath, pmEntryRow("map-pma", "udp", 5400, to)); err != nil {
			t.Fatal(err)
		}
	}
	full := b.Registry
	// The restart with the addon's objects gone and carried.
	aside, err := testbox.Registry(&system.Addon, &fw.PortMap, &fw.PortMapEntry)
	if err != nil {
		t.Fatal(err)
	}
	aside.Carry("/addon/pma")
	b.Registry = aside
	b.Restart()
	if got, _ := b.Engine.AddonPublished("addon:pma", fw.PortMapEntryPath); len(got) != 2 {
		t.Fatalf("after the restart with the addon set aside: %v", got)
	}
	b.Registry = full
	b.Restart()
	if got, _ := b.Engine.AddonPublished("addon:pma", fw.PortMapEntryPath); len(got) != 2 {
		t.Fatalf("after the repair: %v", got)
	}
}

// A-3936: an upgrade or a revert that makes rows already committed give the addon a claim is held to
// the caller's write on each newly claimed path, as a commit is. Version 1 of the test addon grants nothing; carol
// (write under /addon/ and /system/addon only) commits a row naming tun1, which a commit lets her. Version 2's
// same object grants a claim on the tunnel's address: the install, upgrade or revert check names her row (and
// the administrator's row on tun0) as in the way. Controls: a caller who may write the tunnels is told nothing,
// and so is carol for version 1's own objects (nothing new).
func TestAnUpgradeThatGrantsIsHeldToTheCallersWrite(t *testing.T) {
	v1 := strings.Replace(vpnManifest, `"grants":[{"from":"interface","fields":["address"]},{"from":"interface","publish":"/test/route","scope":"via"}]`, `"grants":[]`, 1)
	if v1 == vpnManifest {
		t.Fatal("the version 1 manifest is the same as version 2")
	}
	objsOf := func(src string) []*schema.Object {
		m, err := manifest.Parse([]byte(src))
		if err != nil {
			t.Fatal(err)
		}
		objs, err := m.SchemaObjects()
		if err != nil {
			t.Fatal(err)
		}
		return objs
	}
	b := testbox.NewWith(t, testbox.With{Objects: append([]*schema.Object{&system.Addon}, objsOf(v1)...)})
	a := b.Session("alice")
	b.Base(a)
	c := b.Candidate(a)
	b.Add(a, c, fake.Tunnel.Path, F{"name": "tun1", "parent": "wan0"})
	b.Add(a, c, system.AddonPath, F{"name": "vpn", "disabled": false})
	b.Add(a, c, "/addon/vpn/tunnel", F{"name": "t0", "interface": "tun0"})
	b.MustApply(a, c)
	only := func(path, verb string) bool {
		return verb == "read" || strings.HasPrefix(path, "/addon/") || path == "/system/addon"
	}
	carol := commit.Actor{User: "carol", Via: "api", Group: "ops", Perms: map[commit.Perm]bool{commit.PermRead: true, commit.PermWrite: true, commit.PermCommit: true, commit.PermAddon: true},
		Allow: only, AllowPlain: only}
	cand := b.Candidate(carol)
	b.Add(carol, cand, "/addon/vpn/tunnel", F{"name": "t1", "interface": "tun1"})
	if rep, err := b.Engine.Commit(bg, commit.Request{Actor: carol, Candidate: cand, Message: "test"}); err != nil || rep.Status != commit.StatusApplied {
		t.Fatalf("carol's row under version 1: %v %+v", err, rep)
	}
	got := b.Engine.ActionEnv(carol).NewGrants("addon:vpn", objsOf(vpnManifest))
	joined := strings.Join(got, "; ")
	if !strings.Contains(joined, "/addon/vpn/tunnel t1 claims /test/tunnel tun1") || !strings.Contains(joined, "/addon/vpn/tunnel t0 claims /test/tunnel tun0") {
		t.Errorf("version 2 for carol: %q, want both rows and the tunnels named", got)
	}
	// Controls.
	if got := b.Engine.ActionEnv(carol).NewGrants("addon:vpn", objsOf(v1)); len(got) != 0 {
		t.Errorf("control: version 1 again for carol: %q", got)
	}
	both := func(path, verb string) bool { return only(path, verb) || strings.HasPrefix(path, "/test/") }
	wide := carol
	wide.Allow, wide.AllowPlain = both, both
	if got := b.Engine.ActionEnv(wide).NewGrants("addon:vpn", objsOf(vpnManifest)); len(got) != 0 {
		t.Errorf("control: version 2 for a caller who may write the tunnels: %q", got)
	}
}
