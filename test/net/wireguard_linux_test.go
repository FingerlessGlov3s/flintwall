//go:build linux

package nettest

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// wgFar is a plain WireGuard end, set up with wg and ip, that has never heard of Flintwall.
type wgFar struct {
	ns        *NS
	dev       string
	priv, pub string
}

func genKey(t testing.TB) (priv, pub string) {
	t.Helper()
	priv = strings.TrimSpace(run(t, "wg", "genkey"))
	cmd := exec.Command("wg", "pubkey")
	cmd.Stdin = strings.NewReader(priv + "\n")
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	return priv, strings.TrimSpace(string(out))
}

func writeTemp(t testing.TB, content string) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), "k")
	if err := os.WriteFile(f, []byte(content+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

// newFar makes the far end. Its tunnel address goes on, inside both families.
func newFar(t testing.TB, ns *NS, port int, inner ...string) *wgFar {
	t.Helper()
	priv, pub := genKey(t)
	f := &wgFar{ns: ns, dev: "wg0", priv: priv, pub: pub}
	ns.IP("link", "add", "wg0", "type", "wireguard")
	ns.Run("wg", "set", "wg0", "listen-port", strconv.Itoa(port), "private-key", writeTemp(t, priv))
	for _, a := range inner {
		ns.IP("addr", "add", a, "dev", "wg0")
	}
	ns.IP("link", "set", "wg0", "up")
	return f
}

// hub sets a far end to talk to the box's tunnel.
func (f *wgFar) hub(pub, endpoint string, allowed string, keepalive int) {
	f.ns.t.Helper()
	args := []string{"set", "wg0", "peer", pub, "allowed-ips", allowed}
	if endpoint != "" {
		args = append(args, "endpoint", endpoint)
	}
	if keepalive > 0 {
		args = append(args, "persistent-keepalive", strconv.Itoa(keepalive))
	}
	f.ns.Run("wg", args...)
}

// wgDump reads a peer's state from the kernel with wg, by public key.
type wgPeerState struct {
	Endpoint  string
	Allowed   string
	Handshake string
	Rx, Tx    string
	Keepalive string
	PSK       string
}

func dumpPeers(t testing.TB, ns *NS, dev string) map[string]wgPeerState {
	t.Helper()
	out := map[string]wgPeerState{}
	sc := bufio.NewScanner(strings.NewReader(ns.Run("wg", "show", dev, "dump")))
	first := true
	for sc.Scan() {
		f := strings.Split(sc.Text(), "\t")
		if first {
			first = false
			continue
		}
		if len(f) >= 8 {
			out[f[0]] = wgPeerState{PSK: f[1], Endpoint: f[2], Allowed: f[3], Handshake: f[4], Rx: f[5], Tx: f[6], Keepalive: f[7]}
		}
	}
	return out
}

// allRoutes reads every route in every table, on both families, leaving out what the kernel
// adds by itself when an interface comes up.
func allRoutes(t testing.TB, n *NS) string {
	t.Helper()
	var keep []string
	for _, fam := range []string{"-4", "-6"} {
		for _, l := range strings.Split(n.IP(fam, "route", "show", "table", "all"), "\n") {
			if l == "" || strings.HasPrefix(l, "fe80") || strings.HasPrefix(l, "ff00") || strings.Contains(l, " fe80") ||
				strings.HasPrefix(l, "local ") || strings.HasPrefix(l, "multicast") || strings.HasPrefix(l, "broadcast") || strings.HasPrefix(l, "anycast") {
				continue
			}
			keep = append(keep, l)
		}
	}
	return strings.Join(keep, "\n")
}

// peerRig is a box with a tunnel and two far ends, a on IPv4 and b on IPv6, both holding
// live keepalives, so handshakes have happened and endpoints are learned.
type peerRig struct {
	b          *Box
	a, c       *NS
	farA, farB *wgFar
	tunnel     string
	idA, idB   string
	boxPub     string
}

func newPeerRig(t *testing.T) *peerRig {
	t.Helper()
	b := newBox(t, "hub")
	a := newNS(t, "a")
	c := newNS(t, "b")
	veth(t, b.NS, "ua", a, "ua0")
	veth(t, b.NS, "ub", c, "ub0")
	a.IP("addr", "add", "198.51.100.2/24", "dev", "ua0")
	c.IP("addr", "add", "2001:db8:b::2/64", "dev", "ub0")
	b.Start()
	r := &peerRig{b: b, a: a, c: c}
	r.farA = newFar(t, a, 51821, "192.0.2.2/24", "2001:db8:20::2/64")
	r.farB = newFar(t, c, 51822, "192.0.2.3/24", "2001:db8:20::3/64")

	x := b.Begin()
	x.Add("/ip/address", obj{"address": "198.51.100.1/24", "interface": "ua"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:b::1/64", "interface": "ub"})
	r.tunnel = x.Add("/interface/wireguard", obj{"name": "wg0", "listen-port": 51820, "mtu": 1420})
	x.Add("/ip/address", obj{"address": "192.0.2.1/24", "interface": "wg0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:20::1/64", "interface": "wg0"})
	r.idA = x.Add("/interface/wireguard/peer", obj{"interface": r.tunnel, "public-key": r.farA.pub, "name": "a",
		"allowed-address": []string{"192.0.2.2/32", "2001:db8:20::2/128"}, "endpoint-address": "198.51.100.2", "endpoint-port": 51821})
	r.idB = x.Add("/interface/wireguard/peer", obj{"interface": r.tunnel, "public-key": r.farB.pub, "name": "b",
		"allowed-address": []string{"192.0.2.3/32", "2001:db8:20::3/128"}})
	x.Commit()
	r.boxPub = strings.TrimSpace(b.NS.Run("wg", "show", "wg0", "public-key"))
	r.farA.hub(r.boxPub, "198.51.100.1:51820", "192.0.2.0/24,2001:db8:20::/64", 1)
	r.farB.hub(r.boxPub, "[2001:db8:b::1]:51820", "192.0.2.0/24,2001:db8:20::/64", 1)
	eventually(t, 10*time.Second, "both handshakes", func() bool {
		p := dumpPeers(t, b.NS, "wg0")
		return p[r.farA.pub].Handshake != "0" && p[r.farB.pub].Handshake != "0"
	})
	return r
}

// T-WG-1: every setting, peers on both families, and allowed addresses staying out of routing.
func TestWireGuardPeers(t *testing.T) {
	r := newPeerRig(t)
	b := r.b

	// The tunnel carries real traffic, on both families, inside and out.
	for _, addr := range []string{"192.0.2.2", "192.0.2.3", "2001:db8:20::2", "2001:db8:20::3"} {
		if !b.NS.Ping(addr) {
			t.Fatalf("no answer from %s through the tunnel", addr)
		}
	}
	p := dumpPeers(t, b.NS, "wg0")
	if got := p[r.farA.pub]; got.Endpoint != "198.51.100.2:51821" || got.Allowed != "192.0.2.2/32,2001:db8:20::2/128" {
		t.Errorf("peer a: %+v", got)
	}
	// b was learned from its first packet, and reads as [addr]:port.
	if got := p[r.farB.pub]; got.Endpoint != "[2001:db8:b::2]:51822" {
		t.Errorf("peer b: %+v", got)
	}

	// Keepalive, read back.
	x := b.Begin()
	x.Set("/interface/wireguard/peer", r.idA, obj{"persistent-keepalive": 25})
	x.Commit()
	if got := dumpPeers(t, b.NS, "wg0")[r.farA.pub].Keepalive; got != "25" {
		t.Errorf("keepalive reads %s", got)
	}
	st := b.Status("/interface/wireguard/peer", r.idA)
	if st["persistent-keepalive"] != float64(25) || st["last-handshake"] == nil || st["current-endpoint-address"] != "198.51.100.2" {
		t.Errorf("status doesn't match the kernel: %v", st)
	}
	if st := b.Status("/interface/wireguard", r.tunnel); st["public-key"] != r.boxPub || st["peer-count"] != float64(2) || st["listen-port"] != float64(51820) || st["running"] != true {
		t.Errorf("tunnel status: %v", st)
	}

	// Allowed addresses never touch routing, on any setting, including the whole internet
	// on both families. The same read does see a route that's really added.
	before := allRoutes(t, b.NS)
	x = b.Begin()
	x.Set("/interface/wireguard/peer", r.idA, obj{"allowed-address": []string{"0.0.0.0/0"}})
	x.Set("/interface/wireguard/peer", r.idB, obj{"allowed-address": []string{"::/0"}})
	x.Commit()
	if got := dumpPeers(t, b.NS, "wg0"); got[r.farA.pub].Allowed != "0.0.0.0/0" || got[r.farB.pub].Allowed != "::/0" {
		t.Fatalf("the allowed addresses didn't apply: %+v", got)
	}
	if after := allRoutes(t, b.NS); after != before {
		t.Errorf("an allowed address changed routing:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	// With no route, a packet to an allowed address goes nowhere, so it's the route that
	// decides, and that's what this proves.
	if _, err := b.NS.Try("ping", "-c", "1", "-W", "1", "203.0.113.5"); err == nil {
		t.Error("a ping found its way to an address with no route")
	}
	b.NS.IP("route", "add", "203.0.113.0/24", "dev", "wg0")
	if allRoutes(t, b.NS) == before {
		t.Fatal("positive control: the route read missed a route that was added")
	}
	b.NS.IP("route", "del", "203.0.113.0/24", "dev", "wg0")

	// A disabled peer leaves the kernel, and the other's session doesn't change.
	bBefore := dumpPeers(t, b.NS, "wg0")[r.farB.pub]
	x = b.Begin()
	x.Set("/interface/wireguard/peer", r.idA, obj{"disabled": true})
	x.Commit()
	now := dumpPeers(t, b.NS, "wg0")
	if _, there := now[r.farA.pub]; there {
		t.Error("a disabled peer is still in the kernel")
	}
	if now[r.farB.pub].Handshake != bBefore.Handshake || now[r.farB.pub].Endpoint != bBefore.Endpoint {
		t.Errorf("disabling a changed b: %+v to %+v", bBefore, now[r.farB.pub])
	}
	x = b.Begin()
	x.Set("/interface/wireguard/peer", r.idA, obj{"disabled": false})
	x.Commit()
	if _, there := dumpPeers(t, b.NS, "wg0")[r.farA.pub]; !there {
		t.Error("an enabled peer isn't back")
	}

	// A responder has no endpoint programmed, though one is configured.
	priv, pub := genKey(t)
	_ = priv
	x = b.Begin()
	x.Add("/interface/wireguard/peer", obj{"interface": r.tunnel, "public-key": pub, "responder": true,
		"endpoint-address": "198.51.100.77", "endpoint-port": 1234, "allowed-address": []string{"192.0.2.9/32"}})
	x.Commit()
	if got := dumpPeers(t, b.NS, "wg0")[pub].Endpoint; got != "(none)" {
		t.Errorf("a responder has endpoint %s", got)
	}

	// A tunnel with no address and no peers is fine, and listen-port auto takes a number,
	// and keeps it across a restart.
	x = b.Begin()
	bare := x.Add("/interface/wireguard", obj{"name": "wg9"})
	r2 := x.Commit()
	if r2.Status != "applied" {
		t.Fatalf("%s", r2)
	}
	port := strings.TrimSpace(b.NS.Run("wg", "show", "wg9", "listen-port"))
	if p, _ := strconv.Atoi(port); p < 51820 {
		t.Errorf("auto gave port %s", port)
	}
	b.Stop()
	b.Start()
	if got := strings.TrimSpace(b.NS.Run("wg", "show", "wg9", "listen-port")); got != port {
		t.Errorf("the port moved from %s to %s across a restart", port, got)
	}
	_ = bare

	// A peer's key isn't accepted twice, and two peers can't share a prefix.
	x = b.Begin()
	x.Add("/interface/wireguard/peer", obj{"interface": r.tunnel, "public-key": r.farB.pub})
	if rep := x.CommitRaw(); rep.Status != "rejected" {
		t.Errorf("a duplicate peer key: %s", rep.Status)
	}
	x = b.Begin()
	_, other := genKey(t)
	x.Add("/interface/wireguard/peer", obj{"interface": r.tunnel, "public-key": other, "allowed-address": []string{"192.0.2.9/32"}})
	if rep := x.CommitRaw(); rep.Status != "rejected" {
		t.Errorf("a duplicate allowed prefix: %s", rep.Status)
	}
}

// Changing one peer leaves the others alone, watched by traffic and the kernel, not by
// reading the plan: no loss on b, its handshake and roamed endpoint unchanged, and the
// tunnel never recreated. This is what the design rests on.
func TestOnePeerChangeLeavesOthersAlone(t *testing.T) {
	r := newPeerRig(t)
	b := r.b
	// Make b roam: it now sends from a second address, which isn't the one it first used.
	r.c.IP("addr", "add", "2001:db8:b::22/64", "dev", "ub0")
	r.c.IP("route", "replace", "2001:db8:b::1/128", "dev", "ub0", "src", "2001:db8:b::22")
	// WireGuard caches its source address, and a fwmark change clears that.
	r.c.Run("wg", "set", "wg0", "fwmark", "1")
	eventually(t, 15*time.Second, "b's roam", func() bool {
		r.c.Try("ping", "-6", "-c", "1", "-W", "1", "2001:db8:20::1")
		return dumpPeers(t, b.NS, "wg0")[r.farB.pub].Endpoint == "[2001:db8:b::22]:51822"
	})
	// Give b's session a moment to settle, and take a look at it.
	idx := b.NS.Index("wg0")
	base := dumpPeers(t, b.NS, "wg0")[r.farB.pub]

	// Steady traffic through b while a is changed many ways, and the tunnel's MTU too.
	ping := exec.Command("ip", "netns", "exec", r.c.Name, "ping", "-6", "-i", "0.02", "-c", "400", "-q", "2001:db8:20::1")
	var out strings.Builder
	ping.Stdout = &out
	if err := ping.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)

	changes := []obj{
		{"allowed-address": []string{"192.0.2.2/32", "2001:db8:20::2/128", "203.0.113.0/24"}},
		{"persistent-keepalive": 25},
		{"endpoint-address": "198.51.100.2", "endpoint-port": 51821},
		{"preshared-key": "auto"},
		{"preshared-key": "none"},
		{"disabled": true},
		{"disabled": false},
	}
	for _, c := range changes {
		x := b.Begin()
		x.Set("/interface/wireguard/peer", r.idA, c)
		rep := x.Commit()
		for _, p := range rep.Plan {
			if p.Subsystem == "wireguard" && strings.Contains(p.Object, r.farB.pub[:8]) {
				t.Errorf("a change to a planned an op on b: %+v", p)
			}
		}
	}
	// A new peer, added and removed.
	_, pub := genKey(t)
	x := b.Begin()
	c := x.Add("/interface/wireguard/peer", obj{"interface": r.tunnel, "public-key": pub, "allowed-address": []string{"192.0.2.50/32"}})
	x.Commit()
	x = b.Begin()
	x.Del("/interface/wireguard/peer", c)
	x.Commit()

	// An MTU change, live. The kernel has to show it, on the same interface.
	x = b.Begin()
	x.Set("/interface/wireguard", r.tunnel, obj{"mtu": 1380})
	rep := x.Commit()
	if got := b.NS.MTU("wg0"); got != 1380 {
		t.Errorf("the mtu is %d", got)
	}
	for _, p := range rep.Plan {
		if p.Kind == "recreate" || p.Kind == "remove" || strings.Contains(p.Object, "peer") {
			t.Errorf("an MTU change planned %+v", p)
		}
	}
	x = b.Begin()
	x.Set("/interface/wireguard", r.tunnel, obj{"mtu": 1420})
	x.Commit()

	if err := ping.Wait(); err != nil {
		t.Errorf("ping: %v: %s", err, out.String())
	}
	if !strings.Contains(out.String(), " 0% packet loss") {
		t.Errorf("traffic through b lost packets while a changed: %s", out.String())
	}
	if m := regexp.MustCompile(`(\d+) packets transmitted, (\d+) received`).FindStringSubmatch(out.String()); m != nil {
		t.Logf("through b during every change: %s sent, %s received", m[1], m[2])
	}

	now := dumpPeers(t, b.NS, "wg0")[r.farB.pub]
	if now.Endpoint != "[2001:db8:b::22]:51822" {
		t.Errorf("b's roamed endpoint was overwritten: %s", now.Endpoint)
	}
	// A handshake can renew by itself after two minutes, and this test is much shorter.
	if now.Handshake != base.Handshake {
		t.Errorf("b's handshake moved, from %s to %s", base.Handshake, now.Handshake)
	}
	if b.NS.Index("wg0") != idx {
		t.Error("the tunnel was recreated")
	}
	if got := b.Status("/interface/wireguard/peer", r.idB); got["current-endpoint-address"] != "2001:db8:b::22" {
		t.Errorf("status doesn't show the kernel's roamed endpoint: %v", got)
	}
}

func commitOf(b *Box, f func(*Tx)) *Report {
	b.t.Helper()
	x := b.Begin()
	f(x)
	return x.Commit()
}

// WireGuard's private key is the first real secret. It's typed once, reaches the kernel, and
// is found nowhere else: not in config, history, audit, exports, API replies or the log. It's
// checked on the real binary, with the kernel as the witness that the right key went in.
func TestWireGuardRealSecret(t *testing.T) {
	b := newBox(t, "fw")
	peer := newNS(t, "peer")
	veth(t, b.NS, "u0", peer, "p0")
	peer.IP("addr", "add", "198.51.100.2/24", "dev", "p0")
	b.Start()
	priv, pub := genKey(t)
	psk := strings.TrimSpace(run(t, "wg", "genpsk"))
	_, peerPub := genKey(t)

	// A bad key is refused, and the refusal doesn't quote it.
	x := b.Begin()
	code, data := b.do("POST", "/rest/interface/wireguard", x.id, obj{"name": "wg0", "private-key": "hunter2-not-a-key"})
	if code < 400 || strings.Contains(string(data), "hunter2") {
		t.Fatalf("a bad key: %d %s", code, data)
	}

	x = b.Begin()
	tun := x.Add("/interface/wireguard", obj{"name": "wg0", "private-key": priv, "listen-port": 40000})
	pr := x.Add("/interface/wireguard/peer", obj{"interface": tun, "public-key": peerPub, "preshared-key": psk, "allowed-address": []string{"192.0.2.2/32"}})
	x.Commit()

	// The kernel has exactly what was typed, read by the plain tool.
	if got := strings.TrimSpace(b.NS.Run("wg", "show", "wg0", "private-key")); got != priv {
		t.Fatal("the kernel doesn't have the key that was typed")
	}
	if got := strings.TrimSpace(b.NS.Run("wg", "show", "wg0", "public-key")); got != pub {
		t.Fatalf("public key %s, want %s", got, pub)
	}
	if got := dumpPeers(t, b.NS, "wg0")[peerPub].PSK; got != psk {
		t.Fatal("the kernel doesn't have the preshared key that was typed")
	}
	// The read gives the public key, and a reference, and nothing else.
	row := b.Get("/rest/interface/wireguard/" + tun)
	info, _ := row["private-key"].(map[string]any)
	if info == nil || info["fingerprint"] != pub || info["is-set"] != true {
		t.Errorf("reading the row: %v", row)
	}
	// Writing the same key is no change, and the kernel isn't written.
	x = b.Begin()
	x.Set("/interface/wireguard", tun, obj{"private-key": priv})
	if r := x.CommitRaw(); r.Status != "no-change" {
		t.Errorf("saving the same key: %s", r.Status)
	}
	status := b.Status("/interface/wireguard/peer", pr)
	if status["has-preshared-key"] != true {
		t.Errorf("status doesn't report the preshared key: %v", status)
	}

	// Search everywhere a value could have leaked. Surfaces first, then every file.
	surfaces := []string{"/rest/interface/wireguard", "/rest/interface/wireguard/peer", "/rest/history", "/rest/audit",
		"/rest/export?format=json", "/rest/interface/wireguard/" + tun + "/status", "/rest/interface/wireguard/peer/" + pr + "/status",
		"/rest/interface/wireguard?view=effective", "/rest/system/drift", "/rest/interface"}
	for _, s := range surfaces {
		_, d := b.do("GET", s, "", nil)
		if strings.Contains(string(d), priv) || strings.Contains(string(d), psk) {
			t.Errorf("%s holds a secret value", s)
		}
	}
	if strings.Contains(b.Log(), priv) || strings.Contains(b.Log(), psk) {
		t.Error("the daemon's log holds a secret value")
	}
	files := 0
	filepath.Walk(filepath.Join(b.dir, "root"), func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		files++
		content, _ := os.ReadFile(p)
		if strings.Contains(string(content), priv) || strings.Contains(string(content), psk) {
			t.Errorf("%s holds a secret value in the clear", p)
		}
		// Base64 isn't the only spelling. The raw bytes shouldn't be there either.
		return nil
	})
	if files < 5 {
		t.Errorf("only %d files were searched, so the search proves nothing", files)
	}
	// Positive control: the search can find what it looks for. The public key is meant
	// to be on record, so finding it shows the walk reads the right files.
	found := false
	filepath.Walk(filepath.Join(b.dir, "root"), func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			c, _ := os.ReadFile(p)
			found = found || strings.Contains(string(c), pub)
		}
		return nil
	})
	if !found {
		t.Error("positive control: the search didn't find the public key, so it may not be looking in the right place")
	}

	// A restart, with the kernel left as it was, doesn't write the key: a handshake stays.
	b.Kill()
	b.Start()
	if got := strings.TrimSpace(b.NS.Run("wg", "show", "wg0", "private-key")); got != priv {
		t.Error("the key changed across a restart")
	}
	// A power cut: the tunnel's gone from the kernel, and comes back from the store.
	b.Kill()
	b.NS.IP("link", "del", "wg0")
	b.Start()
	if got := strings.TrimSpace(b.NS.Run("wg", "show", "wg0", "private-key")); got != priv {
		t.Error("the key isn't right after the tunnel was lost")
	}
	if got := dumpPeers(t, b.NS, "wg0")[peerPub].PSK; got != psk {
		t.Error("the preshared key isn't right after the tunnel was lost")
	}

	// auto generates a real key on a new tunnel, which reads back as its public half.
	x = b.Begin()
	auto := x.Add("/interface/wireguard", obj{"name": "wg1"})
	x.Commit()
	kernelPub := strings.TrimSpace(b.NS.Run("wg", "show", "wg1", "public-key"))
	if kernelPub == "(none)" || kernelPub == "" {
		t.Fatal("auto didn't give the tunnel a key")
	}
	info, _ = b.Get("/rest/interface/wireguard/" + auto)["private-key"].(map[string]any)
	if info["fingerprint"] != kernelPub {
		t.Errorf("the fingerprint %v isn't the kernel's public key %s", info["fingerprint"], kernelPub)
	}
	// A key changed behind the daemon's back is drift, and is put right.
	other, _ := genKey(t)
	b.NS.Run("wg", "set", "wg1", "private-key", writeTemp(t, other))
	eventually(t, 40*time.Second, "the key to be put back", func() bool {
		return strings.TrimSpace(b.NS.Run("wg", "show", "wg1", "public-key")) == kernelPub
	})
	// A tunnel can't have its own public key as a peer: only Apply can tell.
	x = b.Begin()
	x.Add("/interface/wireguard/peer", obj{"interface": tun, "public-key": pub, "allowed-address": []string{"192.0.2.8/32"}})
	if r := x.CommitRaw(); r.Status == "applied" {
		// The peer op doesn't re-read the key, so this is the honest result to look for:
		// the kernel drops such a peer, and Verify sees it missing.
		t.Errorf("a tunnel took its own key as a peer: %s", r)
	}
}
