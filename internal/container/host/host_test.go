package host

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/container/lifecycle"
	"flintwall.org/flintwall/internal/container/logrelay"
	"flintwall.org/flintwall/internal/container/spec"
)

func ct() spec.Container {
	return spec.Container{ID: "X", Name: "web", Hostname: "web", Userns: true, IDBase: 1065536,
		Net: &spec.Net{Address: netip.MustParseAddr("192.0.2.10"), Gateway4: netip.MustParseAddr("192.0.2.1"),
			Address6: netip.MustParseAddr("2001:db8:1::10"), Bridge6: []netip.Addr{netip.MustParseAddr("2001:db8:1::1")}}}
}

// The default name servers are the bridge's addresses, both families, and dns replaces them.
func TestResolvConf(t *testing.T) {
	got := string(ResolvConf(ct()))
	if !strings.Contains(got, "nameserver 192.0.2.1\nnameserver 2001:db8:1::1\n") {
		t.Errorf("%s", got)
	}
	c := ct()
	c.DNS, c.DNSSearch = []string{"198.51.100.53"}, []string{"example.org"}
	got = string(ResolvConf(c))
	if strings.Contains(got, "192.0.2.1") || !strings.Contains(got, "nameserver 198.51.100.53\nsearch example.org") {
		t.Errorf("%s", got)
	}
	c = ct()
	c.Net.Address6 = netip.Addr{}
	if strings.Contains(string(ResolvConf(c)), "2001:db8") {
		t.Error("an IPv4-only container was given an IPv6 resolver it can't reach")
	}
}

func TestHosts(t *testing.T) {
	c := ct()
	c.ExtraHosts = []string{"db.example=192.0.2.20"}
	got := string(Hosts(c))
	for _, want := range []string{"192.0.2.10\tweb", "2001:db8:1::10\tweb", "192.0.2.20\tdb.example", "127.0.0.1\tlocalhost"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
}

func TestShiftAndNames(t *testing.T) {
	c := ct()
	if Shift(c, 1000) != 1066536 {
		t.Error(Shift(c, 1000))
	}
	c.Userns = false
	if Shift(c, 1000) != 1000 {
		t.Error("shifted with the host's ids")
	}
	p := Paths{Pool: "zroot/data/container", Run: "/run/flintwall/ctr"}
	if p.ImageDS("sha256:ab") != "zroot/data/container/image/ab" || p.RootDS("X") != "zroot/data/container/ct/X/root" || p.VolDS("X", "M") != "zroot/data/container/ct/X/vol/M" {
		t.Error("dataset names")
	}
}

func TestShimRecord(t *testing.T) {
	f := filepath.Join(t.TempDir(), "shim.json")
	r := ShimRecord{ShimPID: 7, Started: time.Unix(100, 0).UTC(), Exit: lifecycle.Exit{Signal: "SIGKILL", OOM: true}}
	if err := WriteShim(f, r); err != nil {
		t.Fatal(err)
	}
	got, ok := ReadShim(f)
	if !ok || got.ShimPID != 7 || !got.Exit.OOM || !got.Started.Equal(r.Started) {
		t.Errorf("%+v", got)
	}
}

// A container the OOM killer ended before its own memory.events was ever read still says so, from
// the parent's count (found on the lab). A SIGKILL with no OOM kill anywhere, or an OOM kill
// elsewhere ending in a normal exit, isn't one: the controls.
func TestOOMExit(t *testing.T) {
	cases := []struct {
		own, before, after int
		sig                string
		want               bool
	}{
		{1, 0, 1, "SIGKILL", true},
		{0, 3, 4, "SIGKILL", true},
		{0, 3, 3, "SIGKILL", false},
		{0, 3, 4, "", false},
		{0, 3, 4, "SIGTERM", false},
	}
	for _, c := range cases {
		if got := OOMExit(c.own, c.before, c.after, c.sig); got != c.want {
			t.Errorf("%+v: %v", c, got)
		}
	}
}

// A change of log settings reaches the shim's relay through the file the manager leaves: the file is
// applied once, a change of tag redials, a failed redial is tried again, and a rate limit lowered
// takes hold (CT-LOG-LIVE-1).
func TestShimAppliesLogConf(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log.json")
	var sent []logrelay.Line
	base := spec.Log{Target: "system", Tag: "container/c1", Facility: "daemon", RateLimit: 0, MaxLine: 100, Buffer: 5}
	relay := logrelay.New(logrelay.Config{MaxLine: 100, Buffer: 5, Target: "system"}, func(l logrelay.Line) { sent = append(sent, l) })
	applied, at := base, time.Time{}
	var dials []string
	failDial := false
	redial := func(l spec.Log) error {
		if failDial {
			return errors.New("no log socket")
		}
		dials = append(dials, l.Tag+"/"+l.Facility+"/"+l.Target)
		return nil
	}
	now := time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)
	// Control: no file, nothing changes.
	applyLogConf(path, &applied, &at, redial, relay)
	if len(dials) != 0 || applied != base {
		t.Fatalf("no file: %v %+v", dials, applied)
	}
	// A rate limit alone changes the relay and does not redial.
	l := base
	l.RateLimit = 1
	if err := WriteLogConf(path, l); err != nil {
		t.Fatal(err)
	}
	applyLogConf(path, &applied, &at, redial, relay)
	relay.Write("stdout", []byte("a\nb\nc\n"), now)
	if len(dials) != 0 || len(sent) != 1 || relay.Dropped() != 2 {
		t.Errorf("rate limit: dials %v, sent %d, dropped %d", dials, len(sent), relay.Dropped())
	}
	// A tag change redials; a failed dial leaves the old settings and is tried again.
	l.Tag = "mytag"
	failDial = true
	WriteLogConf(path, l)
	os.Chtimes(path, now, now.Add(time.Hour))
	applyLogConf(path, &applied, &at, redial, relay)
	if applied.Tag != "container/c1" {
		t.Errorf("applied a tag the log socket refused: %+v", applied)
	}
	failDial = false
	applyLogConf(path, &applied, &at, redial, relay)
	if applied.Tag != "mytag" || len(dials) != 1 || dials[0] != "mytag/daemon/system" {
		t.Errorf("retry: %+v %v", applied, dials)
	}
	// The same file again is not applied twice.
	applyLogConf(path, &applied, &at, redial, relay)
	if len(dials) != 1 {
		t.Errorf("redialled for an unchanged file: %v", dials)
	}
}

// A shim is gone when its pid is not alive or belongs to another process now (a reused pid),
// and only a record with a start and no exit can say so. The controls: the live shim, one that has
// recorded its exit, and one that has not started.
func TestShimEnded(t *testing.T) {
	t0 := time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)
	live := ShimRecord{ShimPID: 40, ShimStart: "5000", Started: t0}
	startOf := func(pid int) (string, error) {
		switch pid {
		case 40:
			return "5000", nil
		case 41:
			return "9000", nil // the pid taken by another process
		case 43:
			return "", errors.New("too many open files") // could not tell
		}
		return "", nil // not there
	}
	for _, c := range []struct {
		name string
		r    ShimRecord
		want bool
	}{
		{"alive and the same process (control)", live, false},
		{"pid gone", ShimRecord{ShimPID: 42, ShimStart: "5000", Started: t0}, true},
		{"pid reused", ShimRecord{ShimPID: 41, ShimStart: "5000", Started: t0}, true},
		{"a record from before start times were kept, alive (control)", ShimRecord{ShimPID: 41, Started: t0}, false},
		{"a record from before start times were kept, gone", ShimRecord{ShimPID: 42, Started: t0}, true},
		{"unreadable is not gone", ShimRecord{ShimPID: 43, ShimStart: "5000", Started: t0}, false},
		{"unreadable, a record from before start times were kept", ShimRecord{ShimPID: 43, Started: t0}, false},
		{"exit recorded (control)", ShimRecord{ShimPID: 42, ShimStart: "5000", Started: t0, Exited: t0}, false},
		{"not started yet (control)", ShimRecord{ShimPID: 42}, false},
	} {
		if got := ShimEnded(c.r, startOf); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// What the manager writes for a shim that is gone is an exit with an error and a reason, and keeps
// the pid and start the shim wrote.
func TestShimGoneIsAnErrorExit(t *testing.T) {
	t0 := time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)
	r := ShimGone(ShimRecord{ShimPID: 40, Started: t0}, t0.Add(time.Minute), "gone")
	if r.Exited.IsZero() || r.Exit.Code != -1 || r.Why != "gone" || r.ShimPID != 40 || !r.Started.Equal(t0) {
		t.Errorf("%+v", r)
	}
}

// A container's datasets nothing holds are orphans: the root clone and volumes of one the
// manager doesn't know, and a volume no mount row names. The controls: what is held is never listed, and
// neither is a container's own dataset or its vol parent.
func TestOrphanDatasets(t *testing.T) {
	names := []string{"web", "web/root", "web/vol", "web/vol/m1", "web/vol/m2", "gone", "gone/root", "gone/vol", "gone/vol/m9", "weird/other"}
	held := map[string]map[string]bool{"web": {"m1": true}}
	got := OrphanDatasets("zroot/data/container", names, held, nil)
	want := []string{"zroot/data/container/ct/gone/root", "zroot/data/container/ct/gone/vol/m9", "zroot/data/container/ct/web/vol/m2"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("got %v, want %v", got, want)
	}
	for _, g := range got {
		if strings.HasSuffix(g, "/web/root") || strings.HasSuffix(g, "/vol/m1") {
			t.Errorf("held dataset listed: %s", g)
		}
	}
	if got := OrphanDatasets("p", names, map[string]map[string]bool{"web": {"m1": true, "m2": true}, "gone": {"m9": true}}, nil); len(got) != 0 {
		t.Errorf("everything held, yet %v", got)
	}
}

// What a cut restore leaves is an orphan, so the destroy action can remove it: a
// restore-<mount> beside its volume or not, and a replaced-<mount> beside the volume. Not listed: a
// restore-<mount> a live restore is receiving into (the control, for both), a replaced-<mount> with no
// volume (it is the volume's data), and the volume itself.
func TestOrphanDatasetsListWhatACutRestoreLeaves(t *testing.T) {
	names := []string{"web", "web/vol", "web/vol/m1", "web/restore-m1", "web/replaced-m1", "web/restore-m2", "web/replaced-m2", "web/restore-m3", "web/replaced-"}
	held := map[string]map[string]bool{"web": {"m1": true, "m2": true, "m3": true}}
	got := OrphanDatasets("p", names, held, nil)
	want := []string{"p/ct/web/replaced-m1", "p/ct/web/restore-m1", "p/ct/web/restore-m2", "p/ct/web/restore-m3"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("got %v, want %v", got, want)
	}
	// A restore that is running: its scratch dataset is not listed, beside a volume (m1) or not (m2).
	got = OrphanDatasets("p", names, held, map[string]bool{"web/restore-m1": true, "web/restore-m2": true})
	want = []string{"p/ct/web/replaced-m1", "p/ct/web/restore-m3"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("with two restores running: got %v, want %v", got, want)
	}
}
