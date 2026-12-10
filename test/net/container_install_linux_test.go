//go:build linux

package nettest

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// baseState is a hash of what the component must not change: the files of the base (the system's
// directories, but the namespace-local /etc/netns this test makes), and the firewall's ruleset
// without its counters, which move with any traffic.
func baseState(t testing.TB, l *ctLab) (files, rules string) {
	t.Helper()
	out, err := exec.Command("sh", "-c", `find /usr /bin /sbin /lib /etc -xdev -type f -not -path '/etc/netns/*' -print0 | sort -z | xargs -0 sha256sum | sha256sum`).CombinedOutput()
	if err != nil {
		t.Fatalf("hashing the base: %v\n%s", err, out)
	}
	rs, err := l.b.NS.Try("nft", "-s", "list", "ruleset")
	if err != nil {
		t.Fatalf("nft list ruleset: %v\n%s", err, rs)
	}
	h := exec.Command("sha256sum")
	h.Stdin = strings.NewReader(rs)
	hb, _ := h.CombinedOutput()
	return strings.Fields(string(out))[0], strings.Fields(string(hb))[0]
}

// TestContainerComponentLeavesTheBaseAlone is T-CT-1: with no container component installed there is
// no daemon, no binary and no firewall change, and installing and uninstalling it leaves the base as
// it was. The base's files and the stateless ruleset are hashed before, after install and after
// uninstall, and the three match. A bundle with an appended byte, one signed by a key the image
// doesn't trust and one whose crun isn't what its index says are each refused, leaving no dataset,
// with the good bundle installing as the control. The firewall and the component are in the box's
// namespace; the files are the VM's own.
func TestContainerComponentLeavesTheBaseAlone(t *testing.T) {
	l := newCTLab(t)
	x := l.b.Begin()
	l.baseConfig(x)
	x.commitAcked()

	files0, rules0 := baseState(t, l)
	sets0 := zfsNames(t)

	// Nothing of the component exists yet: no process, no cgroup, no table of its own.
	notThere := func(when string) {
		t.Helper()
		if pidAlive("flintwall-ctr") || pidAlive("crun") {
			t.Errorf("%s: a container process is running", when)
		}
		if _, err := os.Stat("/sys/fs/cgroup/flintwall-containers"); err == nil {
			t.Errorf("%s: the containers' cgroup exists", when)
		}
		tables, _ := l.b.NS.Try("nft", "list", "tables")
		for _, ln := range strings.Split(strings.TrimSpace(tables), "\n") {
			if ln != "" && !strings.HasSuffix(ln, " flintwall") {
				t.Errorf("%s: a table that isn't the firewall's: %q", when, ln)
			}
		}
	}
	notThere("before install")

	good := ctBundle(t, l.key, "0.13.9", l.parts)
	other := newCTKey(t)
	changedCrun := append([]byte(nil), l.parts.crun...)
	changedCrun[len(changedCrun)/2] ^= 0xff
	refused := []struct {
		name string
		data []byte
	}{
		{"one byte appended", append(append([]byte(nil), good...), 'x')},
		{"another key's signature", ctBundle(t, other, "0.13.9", l.parts)},
		{"a crun that isn't the index's", ctBundleWith(t, l.key, "0.13.9", l.parts, map[string][]byte{"bin/crun": changedCrun})},
	}
	for _, c := range refused {
		name := strings.ReplaceAll(c.name, " ", "-") + ".fwc"
		if err := os.WriteFile(filepath.Join(l.upload, name), c.data, 0o644); err != nil {
			t.Fatal(err)
		}
		code, out := l.b.runAction("/rest/container/settings/action/install", obj{"file": name})
		if code == 200 {
			t.Errorf("%s: install was accepted: %v", c.name, out)
			continue
		}
		t.Logf("%s: refused: %v", c.name, out["detail"])
		if got := zfsNames(t); !slices.Equal(got, sets0) {
			t.Errorf("%s: datasets left behind: %v (before: %v)", c.name, got, sets0)
		}
		if st := l.b.Status("/container/settings", ""); st["component-installed"] != false {
			t.Errorf("%s: status says installed: %v", c.name, st["component-installed"])
		}
	}
	notThere("after the refused bundles")

	// The control: the good bundle installs, so the refusals above were the bundles' faults.
	l.install("0.13.9")
	if st := l.b.Status("/container/settings", ""); st["component-installed"] != true || st["component-version"] != "0.13.9" {
		t.Fatalf("control: the good bundle isn't installed: %v", st)
	}
	if got := zfsNames(t); !slices.Contains(got, "zroot/data/container/component/0.13.9") {
		t.Errorf("control: no dataset for the installed version: %v", got)
	}
	files1, rules1 := baseState(t, l)
	if files1 != files0 {
		t.Errorf("the base's files changed by installing the component")
	}
	if rules1 != rules0 {
		t.Errorf("the ruleset changed by installing the component")
	}
	notThere("after install")

	code, out := l.b.runAction("/rest/container/settings/action/uninstall", obj{})
	if code != 200 {
		t.Fatalf("uninstall: %d %v", code, out)
	}
	files2, rules2 := baseState(t, l)
	if files2 != files0 {
		t.Errorf("the base's files changed by uninstalling the component")
	}
	if rules2 != rules0 {
		t.Errorf("the ruleset changed by uninstalling the component")
	}
	for _, d := range zfsNames(t) {
		if strings.Contains(d, "/component/") {
			t.Errorf("a component dataset is left after uninstall: %s", d)
		}
	}
	notThere("after uninstall")
}

// TestContainerPurgeDataThenReinstall is T-CT-1's uninstall half with the data: uninstall with
// purge-data destroys the images, containers' roots and the manager's records of the images, and a
// reinstalled component pulls the same image again and runs a container on it. The control is the
// first run. Found in the lab: the records stayed, so the pull after the reinstall said the image was
// stored and fetched nothing.
func TestContainerPurgeDataThenReinstall(t *testing.T) {
	l := newCTLab(t)
	ids := l.up(map[string]obj{"t1": l.toolRow("t1", nil)}, nil)
	images := func() int {
		ents, _ := os.ReadDir(filepath.Join(l.b.dir, "root", "container", "images"))
		return len(ents)
	}
	if images() == 0 {
		t.Fatal("control: no image record after a pull")
	}
	x := l.b.Begin()
	x.Set("/container/settings", "", obj{"disabled": true})
	x.commitAcked()
	eventually(t, 60*time.Second, "the manager is gone", func() bool { return !pidAlive("flintwall-ctr") })
	if code, out := l.b.runAction("/rest/container/settings/action/uninstall", obj{"purge-data": true}); code != 200 {
		t.Fatalf("uninstall purge-data: %d %v", code, out)
	}
	if n := images(); n != 0 {
		t.Errorf("%d image records left after purge-data", n)
	}
	if got := zfsNames(t); len(got) > 0 {
		t.Errorf("datasets left after purge-data: %v", got)
	}
	l.install("0.13.9")
	x = l.b.Begin()
	x.Set("/container/settings", "", obj{"disabled": false})
	x.commitAcked()
	l.pullImage(ipv4, ctReference)
	l.waitState(ids["t1"], "running", 90*time.Second)
	if got := zfsNames(t); !slices.ContainsFunc(got, func(s string) bool { return strings.Contains(s, "/image/") }) {
		t.Errorf("the pull after the reinstall made no image dataset: %v", got)
	}
}
