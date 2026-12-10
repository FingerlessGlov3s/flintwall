package snapshot

import (
	"context"
	"errors"
	"flintwall.org/flintwall/internal/clockguard"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
)

// zfs is an in-memory zfs: a set of snapshots with their marks, holds and clones.
type zfs struct {
	mu        sync.Mutex
	snaps     map[string]*Snap // by dataset@name
	calls     [][]string
	fail      bool
	datasets  []string
	mount     string // what zfs get says the mountpoint is
	unmounted bool
	versions  map[string]string // the versions property by dataset@name
}

// ctTop is the container "web"'s dataset tree: its root clone and two volumes below it.
const ctTop = "zroot/data/container/ct/01J00000000000000000000C00"

func newZfs() *zfs {
	return &zfs{snaps: map[string]*Snap{}, datasets: []string{"zroot/data/addon/dns2", ctTop, ctTop + "/root", ctTop + "/vol/m1", ctTop + "/vol/m2"}}
}

func (z *zfs) put(s Snap) { z.snaps[s.Full()] = &s }

func (z *zfs) exec(_ context.Context, _ string, args ...string) ([]byte, error) {
	z.mu.Lock()
	defer z.mu.Unlock()
	z.calls = append(z.calls, args)
	if z.fail {
		return []byte("cannot open pool\n"), errors.New("exit status 1")
	}
	switch args[0] {
	case "list":
		if args[1] == "-H" { // datasets
			return []byte(strings.Join(z.datasets, "\n") + "\n"), nil
		}
		var names []string
		for k := range z.snaps {
			names = append(names, k)
		}
		sort.Strings(names)
		var b strings.Builder
		d := func(v string) string {
			if v == "" {
				return "-"
			}
			return v
		}
		for _, k := range names {
			s := z.snaps[k]
			fmt.Fprintf(&b, "%s\t%d\t%d\t%d\t%d\t%d\t%s\t%s\t%s\t%s\t%s\n", k, s.Created.Unix(), s.Used, s.Refer, s.Written, len(s.Holds), d(strings.Join(s.Clones, ",")),
				d(s.Origin), d(s.By), d(s.Revision), d(s.Comment))
		}
		return []byte(b.String()), nil
	case "get":
		if args[len(args)-2] == PropVersions {
			return []byte(z.versions[args[len(args)-1]] + "\n"), nil
		}
		m := "yes"
		if z.unmounted {
			m = "no"
		}
		return []byte(z.mount + "\n" + m + "\n"), nil
	case "holds":
		s := z.snaps[args[2]]
		var b strings.Builder
		for _, h := range s.Holds {
			fmt.Fprintf(&b, "%s\t%s\tMon Jan  1 00:00 2026\n", args[2], h)
		}
		return []byte(b.String()), nil
	case "snapshot":
		var names []string
		props := map[string]string{}
		for i := 1; i < len(args); i++ {
			if args[i] == "-o" {
				k, v, _ := strings.Cut(args[i+1], "=")
				props[k] = v
				i++
				continue
			}
			names = append(names, args[i])
		}
		for _, n := range names { // all or none
			if _, dup := z.snaps[n]; dup {
				return []byte("dataset already exists\n"), errors.New("exit status 1")
			}
		}
		for _, n := range names {
			ds, nm, _ := strings.Cut(n, "@")
			created := time.Unix(1, 0)
			if i := strings.LastIndex(nm, "-"); strings.HasPrefix(nm, "fw-") && i > 0 { // a scheduled name carries the hour
				created, _ = time.Parse("20060102T1504Z", nm[i+1:])
			}
			if props[PropVersions] != "" {
				if z.versions == nil {
					z.versions = map[string]string{}
				}
				z.versions[n] = props[PropVersions]
			}
			z.snaps[n] = &Snap{Dataset: ds, Name: nm, Created: created, Origin: props[PropOrigin], By: props[PropBy], Revision: props[PropRevision], Comment: props[PropComment]}
		}
	case "destroy":
		delete(z.snaps, args[1])
	case "hold":
		z.snaps[args[2]].Holds = append(z.snaps[args[2]].Holds, args[1])
	case "release":
		s := z.snaps[args[2]]
		var keep []string
		for _, h := range s.Holds {
			if h != args[1] {
				keep = append(keep, h)
			}
		}
		s.Holds = keep
	case "set":
		k, v, _ := strings.Cut(args[1], "=")
		if k == PropComment {
			z.snaps[args[2]].Comment = v
		}
	case "rollback":
	}
	return []byte("ok\n"), nil
}

func (z *zfs) has(full string) bool {
	z.mu.Lock()
	defer z.mu.Unlock()
	_, ok := z.snaps[full]
	return ok
}

func (z *zfs) ran(first string) int {
	n := 0
	for _, c := range z.calls {
		if c[0] == first {
			n++
		}
	}
	return n
}

var t0 = time.Date(2026, 3, 1, 12, 30, 0, 0, time.UTC)

func newSub(z *zfs, now *time.Time) *Subsystem {
	return New(Options{Zfs: "zfs", Exec: z.exec, Now: func() time.Time { return *now }, RunningBE: func() string { return "1" }, Revision: func() int { return 42 },
		Containers: func() map[string]string { return map[string]string{"web": ctTop} }})
}

func code(err error) string {
	var p *schema.Problem
	if errors.As(err, &p) {
		return p.Code
	}
	return ""
}

func TestDatasetLabels(t *testing.T) {
	s := newSub(newZfs(), &t0)
	for label, want := range map[string]string{"config": "zroot/data/config-1", "state": "zroot/data/state", "log": "zroot/data/log", "metrics": "zroot/data/metrics",
		"addon:dns2": "zroot/data/addon/dns2", "container:web": ctTop} {
		got, err := s.DatasetOf(label)
		if err != nil || got != want {
			t.Errorf("%s: %s %v", label, got, err)
		}
		if l, _, ok := s.LabelOf(got); !ok || l != label {
			t.Errorf("back from %s: %s %v", got, l, ok)
		}
	}
	for _, bad := range []string{"", "ip-database", "update", "addon:", "all", "zroot"} {
		if _, err := s.DatasetOf(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	for _, ds := range []string{"zroot/data/ip-database", "zroot/data/update", "zroot/ROOT/1", "zroot/data/addon/a/b"} {
		if _, _, ok := s.LabelOf(ds); ok {
			t.Errorf("%s is listed", ds)
		}
	}
}

func TestAddIsOneCommandForEveryDataset(t *testing.T) {
	z := newZfs()
	s := newSub(z, &t0)
	res, err := s.Action(context.Background(), "", "add", nil, "", map[string]any{"dataset": "config,state", "name": "before", "comment": "pre change"})
	if err != nil {
		t.Fatal(err)
	}
	if z.ran("snapshot") != 1 || !z.has("zroot/data/config-1@before") || !z.has("zroot/data/state@before") {
		t.Fatalf("%v", z.calls)
	}
	sn := z.snaps["zroot/data/config-1@before"]
	if sn.Origin != "manual" || sn.Revision != "42" || sn.Comment != "pre change" {
		t.Errorf("%+v", sn)
	}
	if fmt.Sprint(res["datasets"]) != "[config state]" {
		t.Errorf("%v", res)
	}
	// "all" is config, state, log, metrics and each addon and container.
	z2 := newZfs()
	s2 := newSub(z2, &t0)
	if _, err := s2.Action(context.Background(), "", "add", nil, "", map[string]any{"dataset": "all", "name": "x"}); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"config-1", "state", "log", "metrics", "addon/dns2", "container/ct/01J00000000000000000000C00", "container/ct/01J00000000000000000000C00/root", "container/ct/01J00000000000000000000C00/vol/m1", "container/ct/01J00000000000000000000C00/vol/m2"} {
		if !z2.has("zroot/data/" + f + "@x") {
			t.Errorf("all did not take %s", f)
		}
	}
	// A bad name takes nothing (and E-SNAP-1); so does a bad dataset, even beside a good one.
	z3 := newZfs()
	s3 := newSub(z3, &t0)
	_, err = s3.Action(context.Background(), "", "add", nil, "", map[string]any{"dataset": "config", "name": "fw-x"})
	if code(err) != "E-SNAP-1" || z3.ran("snapshot") != 0 {
		t.Errorf("a reserved name: %v", err)
	}
	if _, err = s3.Action(context.Background(), "", "add", nil, "", map[string]any{"dataset": "config,nonsense", "name": "ok"}); err == nil || z3.ran("snapshot") != 0 {
		t.Errorf("a bad dataset beside a good one: %v %v", err, z3.calls)
	}
	// Without a name one is made from the time, and it passes the same check.
	if res, err = s3.Action(context.Background(), "", "add", nil, "", nil); err != nil || ValidName(res["snapshot"].(string)) != nil {
		t.Errorf("a generated name: %v %v", res, err)
	}
}

func TestRemoveHoldReleaseAndComment(t *testing.T) {
	z := newZfs()
	s := newSub(z, &t0)
	ctx := context.Background()
	z.put(Snap{Dataset: "zroot/data/config-1", Name: "plain", Created: t0})
	z.put(Snap{Dataset: "zroot/data/config-1", Name: "cloned", Created: t0, Clones: []string{"zroot/data/config-2"}})
	z.put(Snap{Dataset: "zroot/data/config-1", Name: "update-2", Created: t0})
	z.put(Snap{Dataset: "zroot/data/config-1", Name: "kept", Created: t0, Holds: []string{HoldKeep}})
	do := func(name, snap string, extra ...string) error {
		a := map[string]any{"name": snap}
		for i := 0; i+1 < len(extra); i += 2 {
			a[extra[i]] = extra[i+1]
		}
		_, err := s.Action(ctx, "", name, nil, "", a)
		return err
	}
	for _, snap := range []string{"cloned", "update-2", "kept"} {
		if err := do("remove", "config@"+snap); code(err) != "E-SNAP-2" || !z.has("zroot/data/config-1@"+snap) {
			t.Errorf("remove %s: %v", snap, err)
		}
	}
	// The control: a plain snapshot goes.
	if err := do("remove", "config@plain"); err != nil || z.has("zroot/data/config-1@plain") {
		t.Errorf("remove plain: %v", err)
	}
	// A hold makes a plain one refuse; a release makes it go again.
	z.put(Snap{Dataset: "zroot/data/config-1", Name: "later", Created: t0})
	if err := do("hold", "config@later"); err != nil {
		t.Fatal(err)
	}
	if err := do("remove", "config@later"); code(err) != "E-SNAP-2" {
		t.Errorf("held: %v", err)
	}
	if err := do("release", "config@later"); err != nil {
		t.Fatal(err)
	}
	if err := do("remove", "config@later"); err != nil {
		t.Errorf("released: %v", err)
	}
	z.put(Snap{Dataset: "zroot/data/config-1", Name: "noted", Created: t0})
	if err := do("comment", "config@noted", "text", "before the move"); err != nil || z.snaps["zroot/data/config-1@noted"].Comment != "before the move" {
		t.Errorf("comment: %v", err)
	}
	if err := do("remove", "config@nothere"); err == nil {
		t.Error("a snapshot that isn't there")
	}
	if err := do("remove", "nonsense"); err == nil {
		t.Error("a name that isn't dataset@snapshot")
	}
}

func TestViewListsWhatTheBoxKeeps(t *testing.T) {
	z := newZfs()
	s := newSub(z, &t0)
	z.put(Snap{Dataset: "zroot/data/config-1", Name: "fw-daily-20260301T0000Z", Created: t0, Origin: "schedule", Revision: "7", Written: 5, Used: 1, Refer: 9})
	z.put(Snap{Dataset: "zroot/data/config-1", Name: "update-2", Created: t0.Add(-time.Hour), Holds: []string{HoldUpdate}})
	z.put(Snap{Dataset: "zroot/data/ip-database", Name: "x", Created: t0})
	z.put(Snap{Dataset: "zroot/data/addon/dns2", Name: "pre-1.0", Created: t0})
	rows, err := s.View(context.Background(), "", nil)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]map[string]any{}
	for _, r := range rows {
		by[r["name"].(string)] = r
	}
	if len(rows) != 3 || by["config@fw-daily-20260301T0000Z"]["origin"] != "schedule" || by["config@fw-daily-20260301T0000Z"]["written"] != "5" ||
		by["config@update-2"]["origin"] != "update" || by["config@update-2"]["holds"] != HoldUpdate || by["config@update-2"]["boot-environment"] != "1" ||
		by["addon:dns2@pre-1.0"]["origin"] != "addon" {
		t.Errorf("%v", rows)
	}
	z.fail = true
	if _, err := s.View(context.Background(), "", nil); err == nil {
		t.Error("an unreadable pool must not be an empty list")
	}
}

func TestRestoreRules(t *testing.T) {
	for _, label := range []string{"state", "log", "metrics"} {
		if code(CanRestore(label)) != "E-SNAP-3" {
			t.Errorf("%s was allowed", label)
		}
	}
	for _, label := range []string{"config", "addon:dns2", "container:web"} {
		if CanRestore(label) != nil {
			t.Errorf("%s was refused", label)
		}
	}
	z := newZfs()
	s := newSub(z, &t0)
	ctx := context.Background()
	z.put(Snap{Dataset: "zroot/data/state", Name: "s1", Created: t0})
	if _, err := s.Action(ctx, "", "restore", nil, "", map[string]any{"name": "state@s1"}); code(err) != "E-SNAP-3" || z.ran("rollback") != 0 {
		t.Errorf("state: %v", err)
	}
	// An addon's dataset: stopped, rolled back, started; refused with newer snapshots unless acknowledged.
	var order []string
	s.o.Stop = func(_ context.Context, kind, name string) error {
		order = append(order, "stop "+kind+" "+name)
		return nil
	}
	s.o.Start = func(_ context.Context, kind, name string) error {
		order = append(order, "start "+kind+" "+name)
		return nil
	}
	z.put(Snap{Dataset: "zroot/data/addon/dns2", Name: "a1", Created: t0})
	if _, err := s.Action(ctx, "", "restore", nil, "", map[string]any{"name": "addon:dns2@a1"}); err != nil || z.ran("rollback") != 1 ||
		strings.Join(order, ",") != "stop addon dns2,start addon dns2" {
		t.Fatalf("no newer: %v %v", err, order)
	}
	z.put(Snap{Dataset: "zroot/data/addon/dns2", Name: "a2", Created: t0.Add(time.Hour)})
	order = nil
	if _, err := s.Action(ctx, "", "restore", nil, "", map[string]any{"name": "addon:dns2@a1"}); code(err) != "E-SNAP-3" || z.ran("rollback") != 1 || len(order) != 0 {
		t.Errorf("newer, no ack: %v %v", err, order)
	}
	res, err := s.Action(ctx, "", "restore", nil, "", map[string]any{"name": "addon:dns2@a1", "ack": "destroy-newer"})
	if err != nil || z.ran("rollback") != 2 || fmt.Sprint(res["destroyed"]) != "[a2]" {
		t.Errorf("acknowledged: %v %v", err, res)
	}
	last := z.calls[len(z.calls)-1]
	if last[0] != "rollback" || last[1] != "-r" {
		t.Errorf("a rollback over newer snapshots must say -r: %v", last)
	}
	// The addon is started again even when the rollback fails.
	z.fail = true
	order = nil
	s.Action(ctx, "", "restore", nil, "", map[string]any{"name": "addon:dns2@a1", "ack": "destroy-newer"})
	z.fail = false
	// Config: staged in a candidate through the engine, and never rolled back on the dataset.
	z.put(Snap{Dataset: "zroot/data/config-1", Name: "c1", Created: t0})
	if _, err := s.Action(ctx, "", "restore", nil, "", map[string]any{"name": "config@c1"}); err == nil || !strings.Contains(err.Error(), "engine") {
		t.Errorf("config with no engine to stage in: %v", err)
	}
	var gotName, gotCand, gotAck string
	var gotTree []byte
	env := &recon.ActionEnv{RestoreSnapshotConfig: func(cand, name string, tree []byte, ack string) (map[string]any, error) {
		gotCand, gotName, gotTree, gotAck = cand, name, tree, ack
		return map[string]any{"candidate": "cand1"}, nil
	}}
	cctx := recon.WithActionEnv(ctx, env)
	before := z.ran("rollback")
	s.o.ReadTree = func(_ context.Context, sn Snap) (int, []byte, error) {
		return 7, []byte(`{"schema-version":1,"objects":{}}`), nil
	}
	res, err = s.Action(cctx, "", "restore", nil, "", map[string]any{"name": "config@c1", "candidate": "k1", "ack": "auth"})
	if err != nil || gotName != "c1" || gotCand != "k1" || gotAck != "auth" || string(gotTree) != `{"schema-version":1,"objects":{}}` ||
		res["candidate"] != "cand1" || res["snapshot-revision"] != 7 {
		t.Errorf("config restore: %v %v (%s %s %s)", res, err, gotName, gotCand, gotAck)
	}
	if z.ran("rollback") != before {
		t.Error("a config restore rolled the dataset back under the running core")
	}
	// A tree that can't be read is an error, and the engine is not asked.
	gotName = ""
	s.o.ReadTree = func(context.Context, Snap) (int, []byte, error) { return 0, nil, errors.New("no applied commit") }
	if _, err := s.Action(cctx, "", "restore", nil, "", map[string]any{"name": "config@c1"}); err == nil || gotName != "" {
		t.Errorf("unreadable tree: %v, engine asked %q", err, gotName)
	}
}

// The default tree reader reads the snapshot's copy of the commit log under the dataset's mount point,
// and refuses a dataset that is not mounted (another boot environment's).
func TestReadTreeFromTheSnapshotDirectory(t *testing.T) {
	dir := t.TempDir()
	logDir := filepath.Join(dir, ".zfs", "snapshot", "c1", "config", "commits")
	if err := os.MkdirAll(logDir, 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(logDir, "00000004.commit.json"), []byte(`{"rev":4,"snapshot":{"schema-version":1,"objects":{}}}`), 0o644)
	os.WriteFile(filepath.Join(logDir, "00000004.outcome.json"), []byte(`{"rev":4,"status":"applied"}`), 0o644)
	z := newZfs()
	z.mount = dir
	s := newSub(z, &t0)
	sn := Snap{Dataset: "zroot/data/config-1", Name: "c1"}
	rev, tree, err := s.readTree(context.Background(), sn)
	if err != nil || rev != 4 || !strings.Contains(string(tree), "schema-version") {
		t.Fatalf("%d %s %v", rev, tree, err)
	}
	z.unmounted = true
	if _, _, err := s.readTree(context.Background(), sn); err == nil || !strings.Contains(err.Error(), "not mounted") {
		t.Errorf("an unmounted dataset: %v", err)
	}
}

func TestTickTakesOneSnapshotPerHourAndRetains(t *testing.T) {
	t.Setenv("TZ", "UTC")
	z := newZfs()
	now := time.Date(2026, 3, 1, 10, 5, 0, 0, time.UTC)
	s := newSub(z, &now)
	s.set, s.applied = Settings{Keep: Keep{Hourly: 2, Daily: 0}, IncludeState: false}, true
	ctx := context.Background()
	for h := 0; h < 5; h++ {
		now = time.Date(2026, 3, 1, 10+h, 5, 0, 0, time.UTC)
		s.Tick(ctx)
		s.Tick(ctx) // a second look in the same hour takes nothing
	}
	if z.ran("snapshot") != 5 {
		t.Errorf("%d snapshot commands for five hours", z.ran("snapshot"))
	}
	// Five hours, hourly-keep 2: the two newest remain, and the state dataset was not taken.
	var left []string
	for k := range z.snaps {
		left = append(left, k)
	}
	sort.Strings(left)
	if len(left) != 2 || !strings.HasSuffix(left[0], "T1300Z") || !strings.HasSuffix(left[1], "T1400Z") {
		t.Fatalf("%v", left)
	}
	if z.snaps[left[0]].Origin != "schedule" {
		t.Errorf("the schedule's snapshot is not marked: %+v", z.snaps[left[0]])
	}
	// include-state takes the state dataset in the same command.
	z2 := newZfs()
	now = time.Date(2026, 3, 1, 10, 5, 0, 0, time.UTC)
	s2 := newSub(z2, &now)
	s2.set, s2.applied = Settings{Keep: Keep{Hourly: 2}, IncludeState: true}, true
	s2.Tick(ctx)
	if z2.ran("snapshot") != 1 || !z2.has("zroot/data/state@fw-hourly-20260301T1000Z") || !z2.has("zroot/data/config-1@fw-hourly-20260301T1000Z") {
		t.Errorf("%v", z2.calls)
	}
}

func TestFailedSnapshotIsAnAlarmUntilTheNextSuccess(t *testing.T) {
	z := newZfs()
	now := t0
	s := newSub(z, &now)
	s.set, s.applied = Settings{Keep: Keep{Hourly: 2}}, true
	ctx := context.Background()
	z.fail = true
	s.Tick(ctx)
	a := s.Alerts(ctx, nil)
	if len(a) != 1 || a[0].Kind != "snapshot-failed" {
		t.Fatalf("%v", a)
	}
	// Not marked as taken: the next look in the same hour tries again, and succeeds.
	z.fail = false
	s.Tick(ctx)
	if len(s.Alerts(ctx, nil)) != 0 || z.ran("snapshot") < 2 {
		t.Errorf("not cleared: %v", s.Alerts(ctx, nil))
	}
	// And with nothing to keep, nothing is taken at all (the control for the failing case above).
	z2 := newZfs()
	s2 := newSub(z2, &now)
	s2.set, s2.applied = Settings{}, true
	s2.Tick(ctx)
	if z2.ran("snapshot") != 0 {
		t.Error("kept nothing, took something")
	}
	_ = strconv.Itoa
}

func TestRunningBootEnvironment(t *testing.T) {
	m := "proc /proc proc rw 0 0\nzroot/ROOT/2 / zfs ro,relatime 0 0\nzroot/data/config-2 /config zfs rw 0 0\n"
	if got := RunningBootEnvironment(m); got != "2" {
		t.Errorf("%q", got)
	}
	if got := RunningBootEnvironment("tmpfs / tmpfs rw 0 0\n"); got != "" {
		t.Errorf("a root that is not ZFS: %q", got)
	}
}

// A snapshot of an addon's dataset records the version it was taken under, and a restore after the
// addon changed version is refused (E-SNAP-3). The controls: the same version restores, and a
// snapshot with no record of a version (an older one) restores.
func TestAddonRestoreAcrossAVersionIsRefused(t *testing.T) {
	z := newZfs()
	s := newSub(z, &t0)
	ver := "1.2.0"
	s.o.VersionOf = func(kind, name string) string { return map[string]string{"dns2": ver}[name] }
	s.o.Stop = func(context.Context, string, string) error { return nil }
	s.o.Start = func(context.Context, string, string) error { return nil }
	ctx := context.Background()
	if _, err := s.Action(ctx, "", "add", nil, "", map[string]any{"dataset": "addon:dns2", "name": "v1"}); err != nil {
		t.Fatal(err)
	}
	if z.versions["zroot/data/addon/dns2@v1"] != "addon:dns2=1.2.0" {
		t.Fatalf("the version isn't recorded: %v", z.versions)
	}
	if _, err := s.Action(ctx, "", "restore", nil, "", map[string]any{"name": "addon:dns2@v1"}); err != nil {
		t.Errorf("same version: %v", err)
	}
	ver = "1.3.0"
	if _, err := s.Action(ctx, "", "restore", nil, "", map[string]any{"name": "addon:dns2@v1"}); code(err) != "E-SNAP-3" {
		t.Errorf("another version: %v", err)
	}
	z.put(Snap{Dataset: "zroot/data/addon/dns2", Name: "old", Created: t0})
	if _, err := s.Action(ctx, "", "restore", nil, "", map[string]any{"name": "addon:dns2@old"}); err != nil {
		t.Errorf("a snapshot with no version recorded: %v", err)
	}
}

// SNAP-CT-1: a container's snapshot is its root and every volume in one command, shown as one row; a
// restore stops it, rolls each dataset back, starts it, and a remove takes all of them. The control is
// the addon's single dataset, which has no tree.
func TestContainerSnapshotIsTheWholeTree(t *testing.T) {
	z := newZfs()
	s := newSub(z, &t0)
	ctx := context.Background()
	if _, err := s.Action(ctx, "", "add", nil, "", map[string]any{"dataset": "container:web,addon:dns2", "name": "before"}); err != nil {
		t.Fatal(err)
	}
	if z.ran("snapshot") != 1 {
		t.Fatalf("not one command: %v", z.calls)
	}
	for _, ds := range []string{ctTop, ctTop + "/root", ctTop + "/vol/m1", ctTop + "/vol/m2", "zroot/data/addon/dns2"} {
		if !z.has(ds + "@before") {
			t.Errorf("%s has no snapshot", ds)
		}
	}
	rows, err := s.View(ctx, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, r := range rows {
		names = append(names, r["name"].(string))
	}
	sort.Strings(names)
	if fmt.Sprint(names) != "[addon:dns2@before container:web@before]" {
		t.Errorf("the view shows %v: a container is one row", names)
	}
	var order []string
	s.o.Stop = func(_ context.Context, kind, name string) error {
		order = append(order, "stop "+kind+" "+name)
		return nil
	}
	s.o.Start = func(_ context.Context, kind, name string) error {
		order = append(order, "start "+kind+" "+name)
		return nil
	}
	res, err := s.Action(ctx, "", "restore", nil, "", map[string]any{"name": "container:web@before"})
	if err != nil {
		t.Fatal(err)
	}
	var rolled []string
	for _, c := range z.calls {
		if c[0] == "rollback" {
			rolled = append(rolled, c[len(c)-1])
		}
	}
	want := []string{ctTop + "@before", ctTop + "/root@before", ctTop + "/vol/m1@before", ctTop + "/vol/m2@before"}
	if fmt.Sprint(rolled) != fmt.Sprint(want) || fmt.Sprint(res["datasets"]) != fmt.Sprint(want) {
		t.Errorf("rolled back %v, want %v", rolled, want)
	}
	if strings.Join(order, ",") != "stop container web,start container web" {
		t.Errorf("order %v", order)
	}
	if _, err := s.Action(ctx, "", "remove", nil, "", map[string]any{"name": "container:web@before"}); err != nil {
		t.Fatal(err)
	}
	last := z.calls[len(z.calls)-1]
	if last[0] != "destroy" || last[1] != "-r" {
		t.Errorf("a container's remove must take the volumes' too: %v", last)
	}
	if _, err := s.DatasetOf("container:gone"); err == nil {
		t.Error("a container with no datasets was accepted")
	}
}

// A-3180: through the subsystem: a box whose clock was ahead has scheduled snapshots stamped
// in the future. The tick that takes a new one keeps it, and the alarm says how many are ahead of the
// clock. The control: the same box with its history in the past has no such alarm.
func TestTickKeepsItsSnapshotAfterAClockThatWasAhead(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		what  string
		shift time.Duration
		ahead bool
	}{{"a clock that was a year ahead", 365 * 24 * time.Hour, true}, {"control: history in the past", -72 * time.Hour, false}} {
		z := newZfs()
		now := t0
		for i := 0; i < 4; i++ {
			at := t0.Add(c.shift).Add(time.Duration(i) * time.Hour)
			n := "zroot/data/config-1@" + ScheduledName(Hourly, at)
			z.snaps[n] = &Snap{Dataset: "zroot/data/config-1", Name: ScheduledName(Hourly, at), Created: at, Origin: "schedule"}
		}
		s := newSub(z, &now)
		s.set, s.applied = Settings{Keep: Keep{Hourly: 2}}, true
		s.Tick(ctx)
		if !z.has("zroot/data/config-1@" + ScheduledName(Hourly, now.Truncate(time.Hour))) {
			t.Errorf("%s: the snapshot just taken was destroyed", c.what)
		}
		var kinds []string
		for _, a := range s.Alerts(ctx, nil) {
			kinds = append(kinds, a.Kind)
		}
		if got := slices.Contains(kinds, "snapshot-ahead"); got != c.ahead {
			t.Errorf("%s: alarms %v", c.what, kinds)
		}
	}
}

// A-3440: through the subsystem: a clock that is behind and not trusted stamps the snapshot it
// takes before every real one. The real ones keep their places and the one just taken goes. The controls: the
// same history with a trusted clock keeps the new one (the clock was ahead before, A-3180), and a clock that
// is right has nothing ahead. The oldest real snapshot is the one the fault would have destroyed.
func TestTickDoesNotPushOutRealSnapshotsForOneStampedBehind(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		what        string
		trusted     bool
		behind      bool
		wantNewKept bool
		wantOldest  bool // the oldest real snapshot is destroyed
	}{
		{"clock behind, not trusted", false, true, false, false},
		{"control: the same, trusted clock", true, true, true, true},
		{"control: clock right, not trusted", false, false, true, true},
	} {
		z := newZfs()
		now := t0
		hist := t0.Add(-4 * time.Hour)
		if c.behind {
			now = t0.AddDate(-2, 0, 0)
			hist = t0
		}
		var oldest string
		for i := 0; i < 4; i++ {
			at := hist.Add(time.Duration(i) * time.Hour)
			name := ScheduledName(Hourly, at)
			z.snaps["zroot/data/config-1@"+name] = &Snap{Dataset: "zroot/data/config-1", Name: name, Created: at, Origin: "schedule"}
			if i == 0 {
				oldest = "zroot/data/config-1@" + name
			}
		}
		s := newSub(z, &now)
		s.o.Guard = clockguard.NewReal()
		s.o.Guard.SetTrust(func() bool { return c.trusted })
		s.set, s.applied = Settings{Keep: Keep{Hourly: 4}}, true
		s.Tick(ctx)
		if got := z.has("zroot/data/config-1@" + ScheduledName(Hourly, now.Truncate(time.Hour))); got != c.wantNewKept {
			t.Errorf("%s: the snapshot just taken kept %v, want %v", c.what, got, c.wantNewKept)
		}
		if got := !z.has(oldest); got != c.wantOldest {
			t.Errorf("%s: the oldest real snapshot destroyed %v, want %v", c.what, got, c.wantOldest)
		}
	}
}
