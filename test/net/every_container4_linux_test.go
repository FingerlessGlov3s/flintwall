//go:build linux

package nettest

import (
	"archive/tar"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A-2520: the container fields TestEverySetting listed as read back by no case (the setting debt of
// A-2470). Each case sets the field and reads what the backend has: crun's state, /proc, the cgroup, the
// bridge's VLAN table, ZFS, the registry's own log or the dataset a pull made. Each has a control that
// reads the other way, so none can pass by doing nothing. The checks run on the lab's IPv4 and IPv6
// addresses where the field has an address to speak of; the fields that are about the manager's own
// decisions (start-on-boot, the update fields, the registry's) do not differ by family and say so.

// ctSettle waits for a container to be running again on a new first process.
func (l *ctLab) ctSettle(id, before string) {
	l.t.Helper()
	if !poll(120*time.Second, func() bool {
		st := l.cstatus(id)
		p := fmt.Sprint(st["pid"])
		return st["state"] == "running" && p != before && p != "" && p != "<nil>" && p != "0"
	}) {
		l.t.Fatalf("container %s did not come back on a new process: %v", id, l.cstatus(id))
	}
}

// ctChange commits one change to a container and returns the report; with wait, it waits for the restart.
func (l *ctLab) ctChange(id string, fields obj, wait bool) *Report {
	l.t.Helper()
	before := fmt.Sprint(l.cstatus(id)["pid"])
	x := l.b.Begin()
	x.Set("/container", id, fields)
	r := x.commitAcked()
	if r.Status != "applied" && r.Status != "no-change" {
		x.Discard()
		return r
	}
	if wait {
		l.ctSettle(id, before)
	}
	return r
}

// ctRefused commits a change and says the commit was refused with this error code.
func (l *ctLab) ctRefused(id string, fields obj, code string) {
	l.t.Helper()
	r := l.ctChange(id, fields, false)
	if r.Status == "applied" || !r.hasProblem(code, "error") {
		l.t.Errorf("%v: expected %s, got %s\n%s", fields, code, r.Status, r.raw)
	}
}

func (l *ctLab) ctMustApply(id string, fields obj) {
	l.t.Helper()
	if r := l.ctChange(id, fields, true); r.Status != "applied" && r.Status != "no-change" {
		l.t.Fatalf("%v: %s\n%s", fields, r.Status, r.raw)
	}
}

// crunStatus is crun's own state of a container: running, stopped, created, or absent.
func (l *ctLab) crunStatus(id string) string {
	out, err := try(l.crunPath(), "--root", ctRunDir+"/crun", "state", crunID(id))
	if err != nil {
		return "absent"
	}
	var s struct {
		Status string `json:"status"`
	}
	if json.Unmarshal([]byte(out), &s) != nil {
		return "absent"
	}
	return s.Status
}

// bounce stops the component and starts it again, the nearest a lab gets to a boot: what starts is
// what start-on-boot says should.
func (l *ctLab) bounce() {
	l.t.Helper()
	set := func(on bool, want bool) {
		x := l.b.Begin()
		x.Set("/container/settings", "", obj{"disabled": !on})
		if r := x.commitAcked(); r.Status != "applied" {
			l.t.Fatalf("enabled=%v: %s\n%s", on, r.Status, r.raw)
		}
		eventually(l.t, 120*time.Second, fmt.Sprintf("manager-running is %v", want), func() bool {
			return l.b.Status("/container/settings", "")["manager-running"] == want
		})
	}
	set(false, false)
	set(true, true)
}

// ctOrigin is the image dataset a container's root was cloned from.
func ctOrigin(l *ctLab, id string) string { return ctZfsProp("origin", "/root")(l, id) }

func hexOf(digest string) string { return strings.TrimPrefix(digest, "sha256:") }

// TestEveryContainerLifecycle is allow-root, force-unconfined, network and the
// environment rows' value, not-secret and disabled.
func TestEveryContainerLifecycle(t *testing.T) {
	l := newCTLab(t)
	ids := l.up(map[string]obj{"w": l.toolRow("w", obj{"address": "192.0.2.22", "address6": "2001:db8:1::22"})}, nil)
	w := ids["w"]

	// allow-root: uid 0 with the host's ids is refused without it, and with it the first process is
	// the host's root, which /proc on the host shows.
	hostUID := ctProc("Uid")
	if got := hostUID(l, w); strings.HasPrefix(strings.Join(strings.Fields(got), " "), "0 ") {
		t.Errorf("control: the container's first process is already host uid 0: %s", got)
	}
	l.ctRefused(w, obj{"userns": "none", "user": "0:0"}, "E-CT-13")
	l.ctMustApply(w, obj{"userns": "none", "user": "0:0", "allow-root": true})
	if got := strings.Join(strings.Fields(hostUID(l, w)), " "); got != "0 0 0 0" {
		t.Errorf("allow-root: the first process has host uids %q, not root", got)
	}
	if got := ctInside("id -u; cat /proc/self/uid_map | tr -s ' ' | sed 's/^ //'")(l, w); got != "0 0 0 4294967295" {
		t.Errorf("allow-root: inside the container: %q", got)
	}
	seenCT["/container allow-root"] = true
	l.ctMustApply(w, obj{"userns": "auto", "user": nil, "allow-root": false})

	// force-unconfined: seccomp=unconfined is refused without it, and with it no filter is on the process.
	seccomp := ctProc("Seccomp")
	if got := seccomp(l, w); got != "2" {
		t.Errorf("control: the default profile is seccomp mode %q, not 2 (a filter)", got)
	}
	l.ctRefused(w, obj{"seccomp": "unconfined"}, "E-CT-15")
	l.ctMustApply(w, obj{"seccomp": "unconfined", "force-unconfined": true})
	if got := seccomp(l, w); got != "0" {
		t.Errorf("force-unconfined: seccomp mode %q, not 0", got)
	}
	seenCT["/container force-unconfined"] = true
	l.ctMustApply(w, obj{"seccomp": "default", "force-unconfined": false})

	// network: unset, the container has loopback only, and with it eth0 as well; and on both families.
	nics := ctInside("ip link show eth0 >/dev/null 2>&1 && echo eth0 || echo none")
	if got := nics(l, w); got != "eth0" {
		t.Errorf("control: with a network the container has %q", got)
	}
	l.ctMustApply(w, obj{"network": nil, "address": nil, "address6": nil})
	if got := nics(l, w); got != "none" {
		t.Errorf("no network: the container has %q", got)
	}
	l.ctMustApply(w, obj{"network": "apps", "address": "192.0.2.22", "address6": "2001:db8:1::22"})
	for _, c := range []struct{ name, script, want string }{
		{"IPv4", "ip -o -4 addr show dev eth0 | awk '{print $4}'", "192.0.2.22/24"},
		{"IPv6", "ip -o -6 addr show dev eth0 scope global | awk '{print $4}'", "2001:db8:1::22/64"},
	} {
		if got := ctInside(c.script)(l, w); got != c.want {
			t.Errorf("network set again, %s: %q, not %q", c.name, got, c.want)
		}
	}
	seenCT["/container network"] = true

	// image: the container's root is cloned from the image dataset the field names, so a different image is a
	// different origin. (The second image is the lab's, with one more layer.)
	first := l.digests[ctReference]
	if o := ctOrigin(l, w); !strings.Contains(o, hexOf(first)) {
		t.Errorf("control: the root is cloned from %q, not the first image %s", o, hexOf(first))
	}
	second := l.pushEx("apps/img2:v1", ctReference, ctLayer(t, tarEnt{name: "second", data: []byte("2")}), "cosign.key")
	l.pullImage(ipv4, "apps/img2:v1")
	l.ctMustApply(w, obj{"image": l.ref(ipv4, "apps/img2:v1") + "@" + second})
	if o := ctOrigin(l, w); !strings.Contains(o, hexOf(second)) || strings.Contains(o, hexOf(first)) {
		t.Errorf("image: the root is cloned from %q, not the second image %s", o, hexOf(second))
	}
	if got := ctInside("ls /second")(l, w); got != "/second" {
		t.Errorf("image: inside the container /second is %q", got)
	}
	seenCT["/container image"] = true

	// The environment rows.
	printenv := func(name string) func(*ctLab, string) string { return ctInside("printenv " + name) }
	if got := printenv("FOO")(l, w); got != "" {
		t.Errorf("control: FOO is %q before any row", got)
	}
	addEnv := func(f obj) *Report {
		x := l.b.Begin()
		f["container"] = w
		x.Add("/container/env", f)
		before := fmt.Sprint(l.cstatus(w)["pid"])
		r := x.commitAcked()
		if r.Status == "applied" {
			l.ctSettle(w, before)
		} else {
			x.Discard()
		}
		return r
	}
	var foo string
	if r := addEnv(obj{"name": "FOO", "value": "bar"}); r.Status != "applied" {
		t.Fatalf("env FOO: %s\n%s", r.Status, r.raw)
	}
	for _, row := range l.b.Rows("/rest/container/env") {
		if row["name"] == "FOO" {
			foo = fmt.Sprint(row["id"])
		}
	}
	if got := printenv("FOO")(l, w); got != "bar" {
		t.Errorf("env value=bar: the container has FOO=%q", got)
	}
	setEnv := func(id string, f obj) {
		t.Helper()
		before := fmt.Sprint(l.cstatus(w)["pid"])
		x := l.b.Begin()
		x.Set("/container/env", id, f)
		if r := x.commitAcked(); r.Status != "applied" {
			t.Fatalf("env %v: %s\n%s", f, r.Status, r.raw)
		}
		l.ctSettle(w, before)
	}
	setEnv(foo, obj{"value": "baz"})
	if got := printenv("FOO")(l, w); got != "baz" {
		t.Errorf("env value=baz: the container has FOO=%q", got)
	}
	seenCT["/container/env value"] = true
	setEnv(foo, obj{"disabled": true})
	if got := printenv("FOO")(l, w); got != "" {
		t.Errorf("env disabled: the container still has FOO=%q", got)
	}
	setEnv(foo, obj{"disabled": false})
	if got := printenv("FOO")(l, w); got != "baz" {
		t.Errorf("env enabled again: the container has FOO=%q", got)
	}
	seenCT["/container/env disabled"] = true
	// not-secret: a name that sounds secret with a plain value is refused, and accepted with it.
	if r := addEnv(obj{"name": "API_TOKEN", "value": "abc"}); r.Status == "applied" || !r.hasProblem("E-CT-61", "error") {
		t.Errorf("a value under a secret-sounding name: %s\n%s", r.Status, r.raw)
	}
	if got := printenv("API_TOKEN")(l, w); got != "" {
		t.Errorf("the refused variable reached the container: %q", got)
	}
	if r := addEnv(obj{"name": "API_TOKEN", "value": "abc", "not-secret": true}); r.Status != "applied" {
		t.Fatalf("not-secret: %s\n%s", r.Status, r.raw)
	}
	if got := printenv("API_TOKEN")(l, w); got != "abc" {
		t.Errorf("not-secret: the container has API_TOKEN=%q", got)
	}
	seenCT["/container/env not-secret"] = true
}

// TestEveryContainerNetworks is the network rows' vlan, force-physical-port and disabled.
func TestEveryContainerNetworks(t *testing.T) {
	l := newCTLab(t)
	peer := newNS(t, "peer")
	veth(t, l.b.NS, "fp0", peer, "fpq0")
	extra := func(x *Tx) {
		for _, b := range []struct{ name, v4, v6, zone string }{
			{"ctnet-vl", "203.0.113.1/24", "2001:db8:5::1/64", "VL"},
			{"ctnet-v0", "198.19.1.1/24", "2001:db8:7::1/64", "V0"},
			{"ctnet-fp", "198.19.2.1/24", "2001:db8:8::1/64", "FP"},
		} {
			x.Add("/interface/bridge", obj{"name": b.name, "vlan-filtering": b.name != "ctnet-fp"})
			x.Add("/ip/address", obj{"address": b.v4, "interface": b.name})
			x.Add("/ipv6/address", obj{"address": b.v6, "interface": b.name, "no-dad": true})
			x.Add("/firewall/zone", obj{"name": b.zone, "interfaces": []string{b.name}})
		}
		x.Add("/interface/bridge/port", obj{"bridge": "ctnet-fp", "interface": "fp0"})
		x.Add("/container/network", obj{"name": "vl", "interface": "ctnet-vl", "vlan": 40})
		x.Add("/container/network", obj{"name": "v0", "interface": "ctnet-v0"})
	}
	ids := l.up(map[string]obj{
		"t1": l.toolRow("t1", nil),
		"cv": l.toolRow("cv", obj{"network": "vl", "address": "203.0.113.10", "address6": "2001:db8:5::10"}),
		"c0": l.toolRow("c0", obj{"network": "v0", "address": "198.19.1.10", "address6": "2001:db8:7::10"}),
	}, extra)

	// vlan: the host end of the container's pair is in the one VLAN, untagged, and without it in none (the bridges here have no default VLAN).
	vlanOf := func(name string) func() string {
		return func() string {
			ve := fmt.Sprint(l.cstatus(ids[name])["veth-interface"])
			out, _ := l.b.NS.Try("bridge", "vlan", "show", "dev", ve)
			var rows []string
			for i, ln := range strings.Split(strings.TrimSpace(out), "\n") {
				if i == 0 {
					continue // the header
				}
				f := strings.Fields(ln)
				if len(f) > 1 && f[0] == ve {
					f = f[1:]
				}
				rows = append(rows, strings.Join(f, " "))
			}
			return strings.Join(rows, "; ")
		}
	}
	if got := vlanOf("c0")(); got != "" {
		t.Errorf("control: with no vlan the container's port has %q, not no VLAN entry", got)
	}
	if got := vlanOf("cv")(); got != "40 PVID Egress Untagged" {
		t.Errorf("vlan=40: the container's port has %q", got)
	}
	for _, c := range []struct {
		to   any
		want string
	}{{50, "50 PVID Egress Untagged"}, {nil, ""}} {
		before := fmt.Sprint(l.cstatus(ids["cv"])["pid"])
		x := l.b.Begin()
		x.Set("/container/network", "vl", obj{"vlan": c.to})
		if r := x.commitAcked(); r.Status != "applied" {
			t.Fatalf("vlan=%v: %s\n%s", c.to, r.Status, r.raw)
		}
		l.ctSettle(ids["cv"], before)
		if got := vlanOf("cv")(); got != c.want {
			t.Errorf("vlan=%v: the container's port has %q, not %q", c.to, got, c.want)
		}
	}
	seenCT["/container/network vlan"] = true

	// force-physical-port: a bridge with a port of its own is refused without it; with it, the container's
	// host end and the physical port share the bridge, and the peer on that port reaches the container at
	// L2 on both families, which is what the field allows.
	x := l.b.Begin()
	x.Add("/container/network", obj{"name": "fp", "interface": "ctnet-fp"})
	if r := x.commitAcked(); r.Status == "applied" || !r.hasProblem("E-CT-42", "error") {
		t.Errorf("a bridge with a port, no force-physical-port: %s\n%s", r.Status, r.raw)
	} else {
		x.Discard()
	}
	x = l.b.Begin()
	x.Add("/container/network", obj{"name": "fp", "interface": "ctnet-fp", "force-physical-port": true})
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("force-physical-port: %s\n%s", r.Status, r.raw)
	}
	// disabled: a container is refused on a disabled network and runs once it is enabled.
	x = l.b.Begin()
	x.Set("/container/network", "fp", obj{"disabled": true})
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("disabling a network nothing uses: %s\n%s", r.Status, r.raw)
	}
	cf := obj{"name": "cf", "image": l.pinned(ipv4, ctReference), "network": "fp", "address": "198.19.2.10", "address6": "2001:db8:8::10",
		"command": []string{"/bin/sleep"}, "args": []string{"infinity"}}
	x = l.b.Begin()
	x.Add("/container", cf)
	if r := x.commitAcked(); r.Status == "applied" || !r.hasProblem("E-CT-25", "error") {
		t.Errorf("a container on a disabled network: %s\n%s", r.Status, r.raw)
	} else {
		x.Discard()
	}
	x = l.b.Begin()
	x.Set("/container/network", "fp", obj{"disabled": false})
	cfID := x.Add("/container", cf)
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("a container on the enabled network: %s\n%s", r.Status, r.raw)
	}
	l.waitState(cfID, "running", 90*time.Second)
	// A container that is running has usable addresses: duplicate address detection starts when the host end
	// comes up and takes one to two seconds, and a tentative address answers no neighbour solicitation (lab
	// 2026-11-21: the peer's first IPv6 ping failed 3 runs of 15 while this was still tentative). The
	// container's own table is read, and the check is made once, as it is the moment the state says running.
	ctAddrsUsable(l, cfID, "2001:db8:8::10")
	// Disabling it under a running container is refused as well: a network that is gone would leave it
	// attached to nothing.
	x = l.b.Begin()
	x.Set("/container/network", "fp", obj{"disabled": true})
	if r := x.commitAcked(); r.Status == "applied" || !r.hasProblem("E-CT-25", "error") {
		t.Errorf("disabling a network under a running container: %s\n%s", r.Status, r.raw)
	} else {
		x.Discard()
	}
	seenCT["/container/network disabled"] = true

	ve := fmt.Sprint(l.cstatus(cfID)["veth-interface"])
	members := l.b.NS.Run("ip", "-o", "link", "show", "master", "ctnet-fp")
	if !strings.Contains(members, ve) || !strings.Contains(members, "fp0") {
		t.Errorf("force-physical-port: the bridge's members are not the physical port and the container's end %s:\n%s", ve, members)
	}
	peer.IP("link", "set", "fpq0", "up")
	peer.IP("addr", "add", "198.19.2.50/24", "dev", "fpq0")
	peer.IP("-6", "addr", "add", "2001:db8:8::50/64", "dev", "fpq0", "nodad")
	for _, c := range []struct {
		fam   string
		addr  string
		reach bool
	}{{"IPv4", "198.19.2.10", true}, {"IPv6", "2001:db8:8::10", true}, {"IPv4 control, no such host", "198.19.2.99", false}, {"IPv6 control, no such host", "2001:db8:8::99", false}} {
		got := peer.Ping(c.addr)
		if got != c.reach {
			t.Errorf("%s: the peer on the physical port reaching %s is %v, want %v", c.fam, c.addr, got, c.reach)
		}
	}
	seenCT["/container/network force-physical-port"] = true
}

// pushEx puts a one-layer image in the lab registry from the WAN peer: on top of base when it names an
// image, signed by the named cosign key ("" is unsigned). It returns the image's digest.
func (l *ctLab) pushEx(repoTag, base string, layer []byte, signKey string) string {
	l.t.Helper()
	for _, tool := range []string{"crane", "cosign"} {
		if _, err := exec.LookPath(tool); err != nil {
			prereq(l.t, "no %s on this VM", tool)
		}
	}
	dir := l.t.TempDir()
	lf := filepath.Join(dir, "layer.tar.gz")
	if err := os.WriteFile(lf, layer, 0o644); err != nil {
		l.t.Fatal(err)
	}
	repo, tag, _ := strings.Cut(repoTag, ":")
	dst := ctWAN4 + "/" + repo
	env := []string{"SSL_CERT_FILE=" + filepath.Join(l.regDir, "ca.pem"), "COSIGN_PASSWORD=", "COSIGN_YES=true"}
	wan := func(args ...string) string {
		l.t.Helper()
		out, err := l.wan.Try("env", append(append([]string{}, env...), args...)...)
		if err != nil {
			l.t.Fatalf("%s: %v\n%s", strings.Join(args[:2], " "), err, out)
		}
		return strings.TrimSpace(out)
	}
	if base == "" {
		wan("crane", "append", "--oci-empty-base", "-f", lf, "-t", dst+":"+tag+"-base")
		wan("crane", "mutate", "--set-platform", "linux/amd64", "-t", dst+":"+tag, dst+":"+tag+"-base")
	} else {
		wan("crane", "append", "-b", ctWAN4+"/"+base, "-f", lf, "-t", dst+":"+tag)
	}
	digest := wan("crane", "digest", dst+":"+tag)
	digest = digest[strings.LastIndex(digest, "sha256:"):]
	if signKey != "" {
		wan("cosign", "sign", "--key", filepath.Join(l.regDir, signKey), "--tlog-upload=false", "--new-bundle-format=false", "--use-signing-config=false", dst+"@"+digest)
	}
	return digest
}

// blob is n bytes that do not compress, different for each seed so that no two images share a digest.
func blob(n int, seed int) []byte {
	b := make([]byte, n)
	x := uint64(88172645463325252) + uint64(seed)*7919
	for i := range b {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		b[i] = byte(x)
	}
	return b
}

func imageHexes(t testing.TB) string { return strings.Join(imageDatasetsOf(t), " ") }

// TestEveryContainerImagesAndRegistries is the image rows' digest, reference, source and disabled, and the
// registry rows' repository-prefix, username, password, signature-policy, force-no-signature,
// ca-certificate, ca-pem, max-image-size and disabled. A pull is refused with nothing left in the store,
// or made and shows its dataset. The checks run on both families' registry rows.
func TestEveryContainerImagesAndRegistries(t *testing.T) {
	l := newCTLab(t)
	l.up(map[string]obj{"t1": l.toolRow("t1", nil)}, nil)
	setReg := func(name string, f obj) *Report {
		x := l.b.Begin()
		x.Set("/container/registry", name, f)
		r := x.commitAcked()
		if r.Status != "applied" && r.Status != "no-change" {
			x.Discard()
		}
		return r
	}
	mustReg := func(name string, f obj) {
		t.Helper()
		if r := setReg(name, f); r.Status != "applied" && r.Status != "no-change" {
			t.Fatalf("registry %s %v: %s\n%s", name, f, r.Status, r.raw)
		}
	}
	refused := func(what string, ref string, want ...string) string {
		t.Helper()
		before := imageHexes(t)
		code, body := l.pullRaw(ref)
		if code == 200 {
			t.Errorf("%s: the pull of %s was accepted: %s", what, ref, body)
		}
		for _, w := range want {
			if !strings.Contains(strings.ToLower(body), strings.ToLower(w)) {
				t.Errorf("%s: refused, but the answer lacks %q: %s", what, w, problemMsg(body))
			}
		}
		if after := imageHexes(t); after != before {
			t.Errorf("%s: a refused pull changed the image datasets:\nbefore %s\nafter  %s", what, before, after)
		}
		return body
	}
	pulled := func(what string, ref string, digest string) string {
		t.Helper()
		code, body := l.pullRaw(ref)
		if code != 200 {
			t.Errorf("%s: control: the pull of %s failed: %d %s", what, ref, code, problemMsg(body))
			return body
		}
		if !strings.Contains(imageHexes(t), hexOf(digest)) {
			t.Errorf("%s: pulled, but no dataset of %s: %s", what, digest, imageHexes(t))
		}
		return body
	}
	n := 0
	freshIn := func(f family, dir string, size int, signKey string) (string, string) {
		n++
		repo := fmt.Sprintf("%sp%d-%s:v1", dir, n, f.name)
		d := l.pushEx(repo, "", ctLayer(t, tarEnt{name: "etc", typ: tar.TypeDir, mode: 0o755}, tarEnt{name: "etc/blob", data: blob(size, n)}), signKey)
		return l.ref(f, repo), d
	}
	fresh := func(f family, size int, signKey string) (string, string) { return freshIn(f, "evil/", size, signKey) }

	for _, f := range both {
		reg := map[string]string{"ipv4": "lab4", "ipv6": "lab6"}[f.name]
		// repository-prefix: a pull outside it is refused before anything is fetched; one inside it is made.
		// (The prefix is apps/, which the lab's own image rows are under: a row outside a prefix is refused.)
		refOut, _ := fresh(f, 4096, "cosign.key")
		refIn, dIn := freshIn(f, "apps/", 4096, "cosign.key")
		mustReg(reg, obj{"repository-prefix": "apps/"})
		refused(f.name+" repository-prefix", refOut, "repository-prefix")
		pulled(f.name+" repository-prefix", refIn, dIn)
		mustReg(reg, obj{"repository-prefix": nil})

		// max-image-size: an image over it is refused before the download, one under it pulled.
		ref, d := fresh(f, 2<<20, "cosign.key")
		mustReg(reg, obj{"max-image-size": "1M"})
		refused(f.name+" max-image-size", ref, "size")
		mustReg(reg, obj{"max-image-size": "64M"})
		pulled(f.name+" max-image-size", ref, d)

		// ca-certificate and ca-pem: a CA that did not sign the registry's certificate fails the TLS
		// handshake, the lab's own succeeds.
		wrongDir := t.TempDir()
		wrongPEM := ctCA(t, wrongDir)
		x := l.b.Begin()
		x.Add("/system/certificate", obj{"name": "wrong-ca-" + f.name, "source": "imported", "certificate": wrongPEM, "trusted": true})
		x.commitAcked()
		ref, d = fresh(f, 4096, "cosign.key")
		mustReg(reg, obj{"ca-certificate": "wrong-ca-" + f.name})
		refused(f.name+" ca-certificate", ref, "certificate")
		mustReg(reg, obj{"ca-certificate": "lab-ca"})
		pulled(f.name+" ca-certificate", ref, d)
		ref, d = fresh(f, 4096, "cosign.key")
		mustReg(reg, obj{"ca-certificate": nil, "ca-pem": wrongPEM})
		refused(f.name+" ca-pem", ref, "certificate")
		mustReg(reg, obj{"ca-pem": l.caPEM})
		pulled(f.name+" ca-pem", ref, d)
		mustReg(reg, obj{"ca-pem": nil, "ca-certificate": "lab-ca"})

		// signature-policy and force-no-signature: an unsigned image and another key's are refused under
		// require; none needs force-no-signature to be accepted at all, and then pulls both.
		unsigned, du := fresh(f, 4096, "")
		wrongKey, dw := fresh(f, 4096, "other.key")
		refused(f.name+" signature-policy=require, unsigned", unsigned, "E-CT-11")
		refused(f.name+" signature-policy=require, another key", wrongKey, "E-CT-11")
		if r := setReg(reg, obj{"signature-policy": "none"}); r.Status == "applied" || !r.hasProblem("E-CT-71", "error") {
			t.Errorf("%s signature-policy=none without force-no-signature: %s\n%s", f.name, r.Status, r.raw)
		}
		mustReg(reg, obj{"signature-policy": "warn"})
		pulled(f.name+" signature-policy=warn, another key", wrongKey, dw)
		mustReg(reg, obj{"signature-policy": "none", "force-no-signature": true})
		pulled(f.name+" signature-policy=none, unsigned", unsigned, du)
		mustReg(reg, obj{"signature-policy": "require", "force-no-signature": false})
	}
	// disabled: a disabled registry row is not a registry host. The row for the dual-stack name is used,
	// as no image row names it: a registry that an image row's host is refused to be disabled (E-CT-30).
	{
		n++
		repo := fmt.Sprintf("evil/dis%d:v1", n)
		d := l.pushEx(repo, "", ctLayer(t, tarEnt{name: "etc", typ: tar.TypeDir, mode: 0o755}, tarEnt{name: "etc/x", data: []byte("dis")}), "cosign.key")
		ref := ctReg + "/" + repo
		mustReg("lab", obj{"disabled": true})
		refused("disabled", ref, "registry")
		mustReg("lab", obj{"disabled": false})
		pulled("disabled", ref, d)
	}
	for _, f := range []string{"repository-prefix", "max-image-size", "disabled", "ca-certificate", "ca-pem", "signature-policy", "force-no-signature"} {
		seenCT["/container/registry "+f] = true
	}

	// username and password: a second registry on port 8443 with the same files and HTTP basic
	// authentication. No credentials and a wrong password are refused; the right ones pull.
	const pw = "lab-registry-pw-4Rk"
	htpasswd := filepath.Join(l.regDir, "htpasswd")
	if err := os.WriteFile(htpasswd, []byte("labuser:$2a$05$nMSNI7U.RGKzzqg1vTOeVOGxlMFkpuySZdkT9drln47j1N9ydQdmK\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := fmt.Sprintf("version: 0.1\nstorage:\n  filesystem:\n    rootdirectory: %s\nhttp:\n  addr: :8443\n  tls:\n    certificate: %s\n    key: %s\nauth:\n  htpasswd:\n    realm: lab\n    path: %s\n",
		filepath.Join(l.regDir, "data"), filepath.Join(l.regDir, "srv.pem"), filepath.Join(l.regDir, "srv.key"), htpasswd)
	cfgPath := filepath.Join(l.regDir, "config-auth.yml")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	var authLog lockedBuffer
	ar := exec.Command("ip", "netns", "exec", l.wan.Name, "docker-registry", "serve", cfgPath)
	ar.Stdout, ar.Stderr = &authLog, &authLog
	if err := ar.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ar.Process.Kill(); ar.Wait() })
	eventually(t, 15*time.Second, "the authenticating registry answers", func() bool {
		out, _ := l.wan.Try("curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "2", "--cacert", filepath.Join(l.regDir, "ca.pem"), "--resolve", ctReg4+":8443:"+ctWAN4, "https://"+ctReg4+":8443/v2/")
		return strings.TrimSpace(out) == "401"
	})
	for _, f := range both {
		host := f.pick(ctReg4, ctReg6) + ":8443"
		name := "auth-" + f.name
		x := l.b.Begin()
		x.Add("/container/registry", obj{"name": name, "host": host, "trusted-key": []string{strings.TrimSpace(l.trusted)}, "ca-certificate": "lab-ca"})
		if r := x.commitAcked(); r.Status != "applied" {
			t.Fatalf("%s: %s\n%s", name, r.Status, r.raw)
		}
		n++
		repo := fmt.Sprintf("evil/auth%d-%s", n, f.name)
		d := l.pushEx(repo+":v1", "", ctLayer(t, tarEnt{name: "etc", typ: tar.TypeDir, mode: 0o755}, tarEnt{name: "etc/x", data: []byte(f.name)}), "cosign.key")
		ref := host + "/" + repo + ":v1"
		refused(f.name+" no credentials", ref)
		mustReg(name, obj{"username": "labuser", "password": "not-the-password"})
		refused(f.name+" wrong password", ref)
		mustReg(name, obj{"password": pw})
		pulled(f.name+" right password", ref, d)
		// The registry's test action authenticates too, and says no for the wrong password.
		tested := func() (int, obj) { return l.b.runAction("/rest/container/registry/"+name+"/action/test", obj{}) }
		if code, out := tested(); code != 200 {
			t.Errorf("%s: the registry test with the right password: %d %v", f.name, code, out)
		} else {
			t.Logf("%s: registry test with the right password: %v", f.name, out)
		}
		mustReg(name, obj{"password": "not-the-password"})
		code, out := tested()
		t.Logf("%s: registry test with the wrong password: %d %v", f.name, code, out)
		if code == 200 && !strings.Contains(strings.ToLower(fmt.Sprint(out)), "unauthor") && !strings.Contains(strings.ToLower(fmt.Sprint(out)), "401") && !strings.Contains(strings.ToLower(fmt.Sprint(out)), "false") {
			t.Errorf("%s: the registry test with the wrong password says nothing is wrong: %v", f.name, out)
		}
	}
	seenCT["/container/registry username"] = true
	seenCT["/container/registry password"] = true
	if !strings.Contains(authLog.String(), "labuser") && !strings.Contains(authLog.String(), "401") {
		t.Logf("the authenticating registry's log has no sign of the exchange: %q", ctTail(authLog.String(), 400))
	}

	// The image rows. A pull stages its row with source=registry; the rows are committed; remove destroys
	// the dataset of the row it is run on, by the digest in the row.
	refA, dA := fresh(ipv4, 4096, "cosign.key")
	refB, dB := fresh(ipv4, 4096, "cosign.key")
	for _, ref := range []string{refA, refB} {
		x := l.b.Begin()
		code, out := l.pull(x, ref)
		if code != 200 {
			t.Fatalf("pull %s: %d %v", ref, code, out)
		}
		staged := ""
		code, data := l.b.do("GET", "/rest/container/image", x.id, nil)
		if code == 200 {
			staged = string(data)
		}
		// A row at the default is not listed with its source, so a pulled one shows none.
		if strings.Contains(staged, `"source": "upload"`) || !strings.Contains(staged, hexOf(map[string]string{refA: dA, refB: dB}[ref])) {
			t.Errorf("a pull staged a wrong row (an upload source, or not this image): %s", staged)
		}
		if r := x.commitAcked(); r.Status != "applied" {
			t.Fatalf("committing the pulled row: %s\n%s", r.Status, r.raw)
		}
	}
	rowOf := func(digest string) string {
		for _, r := range l.b.Rows("/rest/container/image") {
			if r["digest"] == digest {
				return fmt.Sprint(r["id"])
			}
		}
		return ""
	}
	idA, idB := rowOf(dA), rowOf(dB)
	if idA == "" || idB == "" {
		t.Fatalf("the pulled images have no rows: %q %q", idA, idB)
	}
	// source: an upload row needs no registry host; a registry row does, and is refused without one.
	x := l.b.Begin()
	x.Add("/container/image", obj{"digest": "sha256:" + strings.Repeat("ab", 32), "reference": "unlisted.example.net/apps/x:v1", "source": "registry"})
	if r := x.commitAcked(); r.Status == "applied" || !r.hasProblem("E-CT-30", "error") {
		t.Errorf("source=registry, host not listed: %s\n%s", r.Status, r.raw)
	} else {
		x.Discard()
	}
	x = l.b.Begin()
	x.Add("/container/image", obj{"digest": "sha256:" + strings.Repeat("ab", 32), "reference": "unlisted.example.net/apps/x:v1", "source": "upload"})
	if r := x.commitAcked(); r.Status != "applied" {
		t.Errorf("source=upload, host not listed: %s\n%s", r.Status, r.raw)
	}
	seenCT["/container/image source"] = true
	// reference: verify checks the stored image against the registry row the reference names. lab6 trusts
	// another key only here, so the same image verifies through one reference and not the other.
	mustReg("lab6", obj{"trusted-key": []string{strings.TrimSpace(l.other)}})
	verify := func(id string) (int, obj) { return l.b.runAction("/rest/container/image/"+id+"/action/verify", obj{}) }
	if code, out := verify(idB); code != 200 {
		t.Errorf("control: verify through the trusted registry: %d %v", code, out)
	}
	refRow := func(to string) {
		t.Helper()
		x := l.b.Begin()
		x.Set("/container/image", idB, obj{"reference": to})
		if r := x.commitAcked(); r.Status != "applied" {
			t.Fatalf("reference %s: %s\n%s", to, r.Status, r.raw)
		}
	}
	refRow(strings.Replace(refB, ctReg4, ctReg6, 1))
	if code, out := verify(idB); code == 200 {
		t.Errorf("reference through the registry that trusts another key: verify passed: %v", out)
	}
	refRow(refB)
	if code, out := verify(idB); code != 200 {
		t.Errorf("reference back through the trusted registry: %d %v", code, out)
	}
	seenCT["/container/image reference"] = true
	// disabled: the row of an image a container pins can't be disabled, and an unused row can.
	ctRow := rowOf(l.digests[ctReference])
	x = l.b.Begin()
	x.Set("/container/image", ctRow, obj{"disabled": true})
	if r := x.commitAcked(); r.Status == "applied" || !r.hasProblem("E-CT-10", "error") {
		t.Errorf("disabling the row of a pinned image: %s\n%s", r.Status, r.raw)
	} else {
		x.Discard()
	}
	x = l.b.Begin()
	x.Set("/container/image", idA, obj{"disabled": true})
	if r := x.commitAcked(); r.Status != "applied" {
		t.Errorf("disabling an unused image row: %s\n%s", r.Status, r.raw)
	}
	seenCT["/container/image disabled"] = true
	// digest: remove destroys the dataset of the row's digest and no other.
	if !strings.Contains(imageHexes(t), hexOf(dA)) || !strings.Contains(imageHexes(t), hexOf(dB)) {
		t.Fatalf("control: the datasets lack the two images: %s", imageHexes(t))
	}
	if code, out := l.b.runAction("/rest/container/image/"+idA+"/action/remove", obj{}); code != 200 {
		t.Fatalf("remove: %d %v", code, out)
	}
	if got := imageHexes(t); strings.Contains(got, hexOf(dA)) || !strings.Contains(got, hexOf(dB)) {
		t.Errorf("remove on the row of %s left %s", dA, got)
	}
	seenCT["/container/image digest"] = true
}

// TestEveryContainerUpdates is update-policy, update-check-interval and update-health-wait, read from the
// image dataset each container's root is cloned from and from what the manager reports. The tag of an
// image is moved in the registry between the steps.
func TestEveryContainerUpdates(t *testing.T) {
	l := newCTLab(t)
	l.up(map[string]obj{"t1": l.toolRow("t1", nil)}, nil) // a container, so that the manager runs
	okLayer := func(gen string) []byte {
		return ctLayer(t, tarEnt{name: "ok", data: []byte("1")}, tarEnt{name: "gen", data: []byte(gen)})
	}
	const upd = "apps/upd:v1"
	d1 := l.pushEx(upd, ctReference, okLayer("1"), "cosign.key")
	l.quiet("the first up")
	l.pullImage(ipv4, upd)
	l.quiet("the first pull")
	d2 := l.pushEx(upd, ctReference, okLayer("2"), "cosign.key")
	if d1 == d2 {
		t.Fatal("the moved tag names the same digest")
	}
	pin := func(d string) string { return l.ref(ipv4, upd) + "@" + d }
	health := obj{"health-command": []string{"/bin/sh", "-c", "test -f /ok"}, "health-interval": "1s", "health-timeout": "2s", "health-retries": 1, "health-start-period": "0s"}
	row := func(addr int, policy string, extra obj) obj {
		r := l.toolRow("x", obj{"image": pin(d1), "address": fmt.Sprintf("192.0.2.%d", addr), "address6": fmt.Sprintf("2001:db8:1::%d", addr), "update-policy": policy})
		for k, v := range health {
			r[k] = v
		}
		for k, v := range extra {
			r[k] = v
		}
		return r
	}
	x := l.b.Begin()
	ids := map[string]string{}
	for name, r := range map[string]obj{"man": row(30, "manual", nil), "ntf": row(31, "notify", nil), "aut": row(32, "auto", obj{"update-health-wait": "300s"})} {
		r["name"] = name
		ids[name] = x.Add("/container", r)
	}
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("the containers: %s\n%s", r.Status, r.raw)
	}
	for _, id := range ids {
		l.waitState(id, "running", 120*time.Second)
	}
	l.quiet("the first containers")
	for name, id := range ids {
		if o := ctOrigin(l, id); !strings.Contains(o, hexOf(d1)) {
			t.Errorf("%s: control: the root is cloned from %q, not the first image %s", name, o, hexOf(d1))
		}
	}
	// update-policy: the tag names d2. notify says so and runs d1; auto commits d2 and runs it; manual
	// does neither.
	if !poll(150*time.Second, func() bool {
		return strings.Contains(ctOrigin(l, ids["aut"]), hexOf(d2)) && l.cstatus(ids["aut"])["state"] == "running"
	}) {
		st := l.cstatus(ids["aut"])
		t.Fatalf("auto did not take the moved tag %s: origin %q, check error %v, reverted %v, wait until %v, state %v\ncandidates: %v\ncore: %s", d2, ctOrigin(l, ids["aut"]), st["update-check-error"], st["update-reverted"], st["update-health-wait-until"], st["state"], l.b.Get("/rest/candidate"), ctGrep(l.b.Log(), "update", "E-QUIET", "auto"))
	}
	if got := fmt.Sprint(l.cstatus(ids["ntf"])["update-available"]); got != d2 {
		t.Errorf("update-policy=notify: update-available is %q, not %s", got, d2)
	}
	if o := ctOrigin(l, ids["ntf"]); !strings.Contains(o, hexOf(d1)) {
		t.Errorf("update-policy=notify: the root was cloned from %q, not left on the first image", o)
	}
	if got := fmt.Sprint(l.cstatus(ids["man"])["update-available"]); got != "<nil>" && got != "" {
		t.Errorf("update-policy=manual: update-available is %q", got)
	}
	if o := ctOrigin(l, ids["man"]); !strings.Contains(o, hexOf(d1)) {
		t.Errorf("update-policy=manual: the root was cloned from %q", o)
	}
	seenCT["/container update-policy"] = true

	// update-check-interval: with 24 hours the tag is not looked at again in minutes (auto is no control: its own
	// change of the pin is a reason to look at once), so a tag moved to d3
	// is not seen; changing the interval makes the manager look at once, and then it is.
	d3 := l.pushEx(upd, ctReference, okLayer("3"), "cosign.key")
	time.Sleep(150 * time.Second)
	if got := fmt.Sprint(l.cstatus(ids["ntf"])["update-available"]); got != d2 {
		t.Errorf("update-check-interval=24h: 150 s after the tag moved, update-available is %q, not still %s", got, d2)
	}
	x = l.b.Begin()
	x.Set("/container", ids["ntf"], obj{"update-check-interval": "1h"})
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("interval: %s\n%s", r.Status, r.raw)
	}
	eventually(t, 150*time.Second, "notify looks again once its interval changes", func() bool {
		return fmt.Sprint(l.cstatus(ids["ntf"])["update-available"]) == d3
	})
	seenCT["/container update-check-interval"] = true

	// update-health-wait: the tag now names an image with no /ok, which never turns healthy (its start
	// period outlasts the test, so it is never unhealthy either). With a 10 s wait auto puts the old image
	// back; with a 10 minute wait it is still waiting.
	l.pullImage(ipv4, upd) // d3's row, which the wait containers pin
	l.quiet("the third pull")
	dBad := l.pushEx(upd, ctReference, ctLayer(t, tarEnt{name: "gen", data: []byte("bad")}), "cosign.key")
	x = l.b.Begin()
	for name, r := range map[string]obj{
		"w10":  row(33, "auto", obj{"update-health-wait": "10s", "health-start-period": "30m"}),
		"w600": row(34, "auto", obj{"update-health-wait": "600s", "health-start-period": "30m"}),
	} {
		r["name"] = name
		r["image"] = pin(d3)
		ids[name] = x.Add("/container", r)
	}
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("the wait containers: %s\n%s", r.Status, r.raw)
	}
	l.quiet("the wait containers")
	for _, name := range []string{"w10", "w600"} {
		l.waitState(ids[name], "running", 120*time.Second)
	}
	hexBad := hexOf(dBad)
	// Both take the bad image, one a tick after the other if their image rows for it clashed in one tick.
	// w10 is put back on its own timing, so what is read of it is the reason it was put back.
	if !poll(240*time.Second, func() bool { return strings.Contains(ctOrigin(l, ids["w600"]), hexBad) }) {
		st := l.cstatus(ids["w600"])
		t.Fatalf("w600 did not take the bad image %s: origin %q, state %v, check error %v; candidates: %v; core: %s", dBad, ctOrigin(l, ids["w600"]), st["state"], st["update-check-error"], l.b.Get("/rest/candidate"), ctGrep(l.b.Log(), "update-policy", "E-QUIET", "E-SYSTEM"))
	}
	if !poll(240*time.Second, func() bool {
		return fmt.Sprint(l.cstatus(ids["w10"])["update-reverted"]) != "<nil>" && strings.Contains(ctOrigin(l, ids["w10"]), hexOf(d3)) && l.cstatus(ids["w10"])["state"] == "running"
	}) {
		st := l.cstatus(ids["w10"])
		t.Fatalf("w10 was not put back on the image it had: origin %q, state %v, reverted %v, check error %v", ctOrigin(l, ids["w10"]), st["state"], st["update-reverted"], st["update-check-error"])
	}
	if o := ctOrigin(l, ids["w600"]); !strings.Contains(o, hexBad) {
		t.Errorf("update-health-wait=600s: put back after the 10 s one was: %q", o)
	}
	if st := l.cstatus(ids["w600"]); fmt.Sprint(st["update-health-wait-until"]) == "<nil>" {
		t.Errorf("update-health-wait=600s: no wait is shown: %v", st)
	}
	if got := fmt.Sprint(l.cstatus(ids["w10"])["update-reverted"]); got == "<nil>" || got == "" {
		t.Errorf("update-health-wait=10s: no reason is shown for the revert")
	}
	seenCT["/container update-health-wait"] = true
}

// TestEveryContainerComponentKeep is /container/settings component-keep: the versions that stay after an
// update, read from the component's datasets.
func TestEveryContainerComponentKeep(t *testing.T) {
	l := newCTLab(t)
	l.up(map[string]obj{"t1": l.toolRow("t1", nil)}, nil) // a container, so that the manager runs
	versions := func() []string {
		var out []string
		for _, d := range zfsNames(t) {
			if v, ok := strings.CutPrefix(d, "zroot/data/container/component/"); ok && !strings.Contains(v, "/") && !strings.Contains(v, "@") {
				out = append(out, v)
			}
		}
		slices.Sort(out)
		return out
	}
	update := func(v string) {
		t.Helper()
		name := "containers-" + v + ".fwc"
		l.writeBundle(name, v, l.key)
		if code, out := l.b.runAction("/rest/container/settings/action/update", obj{"file": name}); code != 200 {
			t.Fatalf("update to %s: %d %v", v, code, out)
		}
	}
	setKeep := func(n int) {
		x := l.b.Begin()
		x.Set("/container/settings", "", obj{"component-keep": n})
		if r := x.commitAcked(); r.Status != "applied" {
			t.Fatalf("component-keep=%d: %s\n%s", n, r.Status, r.raw)
		}
	}
	want := func(what string, w ...string) {
		t.Helper()
		slices.Sort(w)
		if got := versions(); !slices.Equal(got, w) {
			t.Errorf("%s: the component datasets are %v, not %v", what, got, w)
		}
	}
	setKeep(2)
	update("0.13.10")
	update("0.13.11")
	want("component-keep=2 after two updates", "0.13.9", "0.13.10", "0.13.11")
	kept := fmt.Sprint(l.b.Status("/container/settings", "")["component-kept"])
	if !strings.Contains(kept, "0.13.9") || !strings.Contains(kept, "0.13.10") {
		t.Errorf("component-keep=2: component-kept is %s", kept)
	}
	setKeep(1)
	update("0.13.12")
	want("component-keep=1 after a third update", "0.13.11", "0.13.12")
	seenCT["/container/settings component-keep"] = true
}

func init() {
	for _, f := range []string{
		"/container image", "/container allow-root", "/container force-unconfined", "/container network",
		"/container update-policy", "/container update-check-interval", "/container update-health-wait",
		"/container/env value", "/container/env not-secret", "/container/env disabled",
		"/container/network vlan", "/container/network force-physical-port", "/container/network disabled",
		"/container/image digest", "/container/image reference", "/container/image source", "/container/image disabled",
		"/container/registry repository-prefix", "/container/registry username", "/container/registry password",
		"/container/registry signature-policy", "/container/registry force-no-signature", "/container/registry ca-certificate",
		"/container/registry ca-pem", "/container/registry max-image-size", "/container/registry disabled",
		"/container/settings component-keep",
	} {
		coveredBy(map[string]string{f: "set, and read from crun's state, /proc, the bridge's VLAN table, the image datasets, the registry's own answer or the component's datasets, each against a control, in the every-container tests of every_container4_linux_test.go"})
	}
	coveredBy(map[string]string{"/container start-on-boot": "set to false and read from crun after a core restart, against a neighbour at the default and a commit that starts it, in TestContainerStartOnBootAcrossACoreRestart"})
	for k, v := range map[string]string{
		"/container/network name":        "a display name: a container names its network by the row, the host end is aliased by the container's name, and status shows the name it reads from the row. Nothing in the kernel carries it",
		"/container/mount name":          "a display name: the dataset is named by the row's id, so renaming moves nothing (the field's own help). Nothing in ZFS or the container carries it",
		"/container/registry name":       "a display name: pulls find a registry by its host. status and the logs show the name it reads from the row",
		"/container/registry auth-hosts": "needs a registry that sends a token realm on another host, and a token server there; the lab has neither, so the refusal of an unlisted realm is not read back (parked as CT-AUTHHOSTS-1)",
	} {
		notKernel[k] = v
	}
}

// ctGrep is the lines of a log that hold any of the words.
func ctGrep(log string, words ...string) string {
	var out []string
	for _, ln := range strings.Split(log, "\n") {
		for _, w := range words {
			if strings.Contains(ln, w) {
				out = append(out, ln)
				break
			}
		}
	}
	if len(out) > 20 {
		out = out[len(out)-20:]
	}
	return strings.Join(out, "\n")
}

// quiet discards any candidate left open, as update-policy=auto commits only while none is, and says which
// there were: a step of this test that left one would otherwise hold the update back without a word.
func (l *ctLab) quiet(after string) {
	l.t.Helper()
	cands, _ := l.b.Get("/rest/candidate")["candidates"].([]any)
	for _, c := range cands {
		id := fmt.Sprint(c.(obj)["id"])
		l.t.Logf("after %s: a candidate was left open (%v); discarding it so that auto can commit", after, c)
		l.b.do("POST", "/rest/discard", id, nil)
	}
}

// ctAddrsUsable fails the test when a container's eth0 has a tentative or duplicate IPv6 address, or lacks
// the one it should have (the control: an address that is not there is not usable either).
func ctAddrsUsable(l *ctLab, id, want string) {
	l.t.Helper()
	out, err := l.exec(id, "cat", "/proc/net/if_inet6")
	if err != nil {
		l.t.Fatalf("reading the container's IPv6 addresses: %v\n%s", err, out)
	}
	found := false
	for _, ln := range strings.Split(out, "\n") {
		f := strings.Fields(ln)
		if len(f) < 6 || f[5] != "eth0" {
			continue
		}
		flags, perr := strconv.ParseUint(f[4], 16, 32)
		if perr != nil {
			l.t.Fatalf("the container's address line %q: %v", ln, perr)
		}
		ip := net.ParseIP(fmt.Sprintf("%s:%s:%s:%s:%s:%s:%s:%s", f[0][0:4], f[0][4:8], f[0][8:12], f[0][12:16], f[0][16:20], f[0][20:24], f[0][24:28], f[0][28:32]))
		if flags&0x40 != 0 || flags&0x08 != 0 {
			l.t.Errorf("the container is running and its %s is %s (flags %#x): a tentative address answers nothing and cannot be bound", ip, map[bool]string{true: "tentative", false: "a duplicate"}[flags&0x40 != 0], flags)
		}
		if ip.Equal(net.ParseIP(want)) {
			found = true
		}
	}
	if !found {
		l.t.Errorf("the container has no %s on eth0:\n%s", want, out)
	}
}
