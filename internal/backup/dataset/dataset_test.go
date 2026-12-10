package dataset

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/backup"
	"flintwall.org/flintwall/internal/container/restoremark"
	"flintwall.org/flintwall/internal/schema"
)

// fakeZFS is a few datasets in memory with the zfs commands this package runs. A stream is the
// dataset's data, so what a restore leaves can be compared with what the backup was made from.
type fakeZFS struct {
	ds    map[string]*fds
	log   []string
	fail  map[string]error // a piece of a command line, failing the first command that has it
	mount map[string]bool
}

type fds struct {
	data  string
	snaps []string // names after @, oldest first
	props map[string]string
	// snapProps are the user properties a snapshot holds, by its name: what the dataset had when it was taken.
	snapProps map[string]map[string]string
	// created is the time a snapshot was stamped with, by its name, where it is not the default for its place.
	created map[string]int64
}

func newFake() *fakeZFS {
	return &fakeZFS{ds: map[string]*fds{}, fail: map[string]error{}, mount: map[string]bool{}}
}

func (f *fakeZFS) add(name, data string, props map[string]string, snaps ...string) {
	f.ds[name] = &fds{data: data, snaps: snaps, props: props}
}

func (f *fakeZFS) run(_ context.Context, stdin io.Reader, args ...string) ([]byte, error) {
	f.log = append(f.log, strings.Join(args, " "))
	joined := strings.Join(args, " ")
	for k, err := range f.fail {
		if strings.Contains(joined, k) {
			delete(f.fail, k) // one failure, so the undo that follows can work
			return nil, err
		}
	}
	last := args[len(args)-1]
	// A dataset's parent must be there, as zfs says, down to <pool>/ct, which the manager makes.
	parentOK := func(name string) bool {
		par := path.Dir(name)
		return len(par) <= len(pool+"/ct") || f.ds[par] != nil
	}
	switch args[0] {
	case "create":
		if f.ds[last] != nil {
			return nil, errors.New("zfs create: dataset already exists")
		}
		props := map[string]string{}
		for i := 1; i < len(args)-1; i++ {
			if args[i] == "-o" {
				k, v, _ := strings.Cut(args[i+1], "=")
				props[k] = v
			}
		}
		if slices.Contains(args, "-p") {
			for par := path.Dir(last); len(par) > len(pool+"/ct"); par = path.Dir(par) {
				if f.ds[par] == nil {
					f.ds[par] = &fds{props: map[string]string{}}
				}
			}
		} else if !parentOK(last) {
			return nil, errors.New("zfs create: parent does not exist")
		}
		f.ds[last] = &fds{props: props}
		return nil, nil
	case "list":
		if slices.Contains(args, "snapshot") {
			d := f.ds[last]
			if d == nil {
				return nil, errors.New("zfs list: dataset does not exist")
			}
			// Listed as zfs does: by the property named after -s, oldest first. createtxg is the order they were
			// taken in; creation is the time stamped on them, which a clock that was ahead makes untrue.
			stamp := func(i int) int64 {
				if c, ok := d.created[d.snaps[i]]; ok {
					return c
				}
				return int64(1700000000 + i*3600)
			}
			order := make([]int, len(d.snaps))
			for i := range order {
				order[i] = i
			}
			if i := slices.Index(args, "-s"); i >= 0 && args[i+1] == "creation" {
				sort.SliceStable(order, func(x, y int) bool { return stamp(order[x]) < stamp(order[y]) })
			}
			var b strings.Builder
			for _, i := range order {
				fmt.Fprintf(&b, "%s@%s\t%d\n", last, d.snaps[i], stamp(i))
			}
			return []byte(b.String()), nil
		}
		if f.ds[last] == nil {
			return nil, errors.New("zfs list: dataset does not exist")
		}
		return []byte(last + "\n"), nil
	case "send":
		ds, snap, _ := strings.Cut(last, "@")
		d := f.ds[ds]
		if d == nil || !slices.Contains(d.snaps, snap) {
			return nil, errors.New("zfs send: no such snapshot")
		}
		if args[1] == "-nP" {
			n := len(d.data)
			return []byte(fmt.Sprintf("full\t%s\t%d\nsize\t%d\n", last, n, n)), nil
		}
		// The stream is the data and the snapshot's name: what a snapshot of it held.
		return append(plainHeader(), []byte(snap+"|"+d.data)...), nil
	case "receive":
		if f.ds[last] != nil {
			return nil, errors.New("zfs receive: destination exists")
		}
		if !parentOK(last) {
			return nil, errors.New("zfs receive: parent does not exist")
		}
		b, err := io.ReadAll(stdin)
		if err != nil {
			// zfs sees the end of its input early, and fails, leaving nothing.
			return nil, errors.New("zfs receive: incomplete stream")
		}
		if len(b) >= len(plainHeader()) {
			b = b[len(plainHeader()):]
		}
		snap, data, ok := strings.Cut(string(b), "|")
		if !ok {
			return nil, errors.New("zfs receive: invalid stream")
		}
		f.ds[last] = &fds{data: data, snaps: []string{snap}, props: map[string]string{"canmount": "noauto"}}
		return nil, nil
	case "inherit":
		if d := f.ds[last]; d != nil {
			delete(d.props, args[1])
		}
		return nil, nil
	case "get":
		if name, snap, ok := strings.Cut(last, "@"); ok {
			d := f.ds[name]
			if d == nil || !slices.Contains(d.snaps, snap) {
				return nil, errors.New("zfs get: snapshot does not exist")
			}
			if v, ok := d.snapProps[snap][args[len(args)-2]]; ok {
				return []byte(v + "\n"), nil
			}
			return []byte("-\n"), nil
		}
		d := f.ds[last]
		if d == nil {
			return nil, errors.New("zfs get: dataset does not exist")
		}
		if slices.Contains(args, "mounted") {
			if f.mount[last] {
				return []byte("yes\n"), nil
			}
			return []byte("no\n"), nil
		}
		var keys []string
		for k := range d.props {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var b strings.Builder
		for _, k := range keys {
			b.WriteString(k + "\t" + d.props[k] + "\n")
		}
		return []byte(b.String()), nil
	case "unmount":
		f.mount[last] = false
		return nil, nil
	case "rename":
		from, to := args[1], args[2]
		if f.ds[from] == nil || f.ds[to] != nil || !parentOK(to) {
			return nil, errors.New("zfs rename: bad names")
		}
		f.ds[to], f.mount[to] = f.ds[from], f.mount[from]
		delete(f.ds, from)
		delete(f.mount, from)
		return nil, nil
	case "set":
		d := f.ds[last]
		for _, kv := range args[1 : len(args)-1] {
			k, v, _ := strings.Cut(kv, "=")
			d.props[k] = v
		}
		return nil, nil
	case "destroy":
		if f.ds[last] == nil {
			return nil, errors.New("zfs destroy: dataset does not exist")
		}
		for n := range f.ds {
			if strings.HasPrefix(n, last+"/") {
				if !slices.Contains(args, "-r") {
					return nil, errors.New("zfs destroy: filesystem has children")
				}
				delete(f.ds, n)
			}
		}
		delete(f.ds, last)
		return nil, nil
	}
	return nil, fmt.Errorf("fake zfs: %v", args)
}

// out is the fake's streaming send.
func (f *fakeZFS) out(ctx context.Context, w io.Writer, args ...string) error {
	b, err := f.run(ctx, nil, args...)
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

func (f *fakeZFS) did(prefix string) int {
	for i, l := range f.log {
		if strings.HasPrefix(l, prefix) {
			return i
		}
	}
	return -1
}

// plainHeader is the start of a plain full send of one dataset, as zfs writes it: a begin record with the
// stream magic, the substream type and no incremental source. The fake's stream follows it.
func plainHeader() []byte { return streamHeader(0x2F5bacbac, 1, 0) }

// streamHeader is a begin record: its magic, the version word (bits 0 and 1 are the header type: 1 a
// plain stream, 2 a replication stream) and the guid of the snapshot it is incremental from.
func streamHeader(magic, versionInfo, fromGUID uint64) []byte {
	b := make([]byte, 312)
	binary.LittleEndian.PutUint64(b[8:], magic)
	binary.LittleEndian.PutUint64(b[16:], versionInfo)
	binary.LittleEndian.PutUint64(b[40:], 0x1234)
	binary.LittleEndian.PutUint64(b[48:], fromGUID)
	return b
}

const (
	pool = "zroot/flintwall"
	ctA  = "01CT00000000000000000000A1"
	ctB  = "01CT00000000000000000000B1"
	mntA = "01MNT0000000000000000000A1"
	mntB = "01MNT0000000000000000000B1"
	mntT = "01MNT0000000000000000000T1"
)

func dsOf(ct, m string) string { return pool + "/ct/" + ct + "/vol/" + m }

type rig struct {
	f       *fakeZFS
	h       *Host
	stopped []string
	started []string
	active  map[string]bool
	vols    map[string]Volume
}

func newRig(t *testing.T) *rig {
	t.Helper()
	f := newFake()
	r := &rig{f: f, active: map[string]bool{"web": true}}
	vols := map[string]Volume{
		mntA: {MountID: mntA, MountName: "data", ContainerID: ctA, Container: "web", Dataset: dsOf(ctA, mntA), MountPoint: "/var/vol/a"},
		mntB: {MountID: mntB, MountName: "cache", ContainerID: ctB, Container: "db", Dataset: dsOf(ctB, mntB), MountPoint: "/var/vol/b"},
	}
	r.vols = vols
	r.h = &Host{Zfs: f.run, ZfsOut: f.out,
		Volume: func(_ *schema.Effective, id string) (Volume, error) {
			v, ok := r.vols[id]
			if !ok {
				return Volume{MountID: id}, errors.New("there is no such mount in the config")
			}
			return v, nil
		},
		Stop: func(_ context.Context, n string) (bool, error) {
			r.stopped = append(r.stopped, n)
			return r.active[n], nil
		},
		Start: func(_ context.Context, n string) error { r.started = append(r.started, n); return nil }}
	for _, ct := range []string{ctA, ctB} {
		f.add(pool+"/ct/"+ct, "", map[string]string{"canmount": "off"})
		f.add(pool+"/ct/"+ct+"/vol", "", map[string]string{})
	}
	f.add(dsOf(ctA, mntA), "original-A", map[string]string{"mountpoint": "/var/vol/a", "canmount": "noauto", "refquota": "1073741824", "flintwall:idbase": "100000"}, "hourly-1", "hourly-2")
	// The newest snapshot was taken while the volume's files were in the range that starts at 100000.
	f.ds[dsOf(ctA, mntA)].snapProps = map[string]map[string]string{"hourly-2": {"flintwall:idbase": "100000"}}
	f.add(dsOf(ctB, mntB), "original-B", map[string]string{"canmount": "noauto"}, "hourly-1")
	f.mount[dsOf(ctA, mntA)] = true
	return r
}

func TestPreviewReadsTheNewestSnapshotAndItsSize(t *testing.T) {
	r := newRig(t)
	got := r.h.Preview(context.Background(), nil, []string{mntA})
	if len(got) != 1 || got[0].Err != "" {
		t.Fatalf("%+v", got)
	}
	if got[0].Snapshot != dsOf(ctA, mntA)+"@hourly-2" || got[0].Bytes != int64(len("original-A")) {
		t.Fatalf("the newest snapshot and its size: %+v", got[0])
	}
	if !strings.Contains(got[0].Line(), "web/data") || !strings.Contains(got[0].Line(), "10 bytes") {
		t.Fatalf("line %q", got[0].Line())
	}
	// Reading changes nothing and sends nothing.
	if r.f.did("send -nP") < 0 || r.f.did("send "+dsOf(ctA, mntA)) >= 0 {
		t.Fatalf("a preview estimates and does not send: %v", r.f.log)
	}
}

// A-4085: the newest snapshot is the last one taken, not the one stamped latest. A snapshot stamped while
// the clock was ahead stays the latest by its stamp until the clock passes it, and every backup before then would
// hold that old state. Control: with nothing stamped out of order the last taken is the newest either way.
func TestPreviewTakesTheSnapshotLastTakenWhateverItsStamp(t *testing.T) {
	r := newRig(t)
	d := r.f.ds[dsOf(ctA, mntA)]
	// hourly-1 was taken first and stamped a year ahead; hourly-2 was taken after, with the clock right.
	d.created = map[string]int64{"hourly-1": 1700000000 + 365*24*3600, "hourly-2": 1700003600}
	got := r.h.Preview(context.Background(), nil, []string{mntA})
	if len(got) != 1 || got[0].Err != "" {
		t.Fatalf("%+v", got)
	}
	if got[0].Snapshot != dsOf(ctA, mntA)+"@hourly-2" {
		t.Errorf("a snapshot stamped ahead was taken as the newest: %s", got[0].Snapshot)
	}
	// The fake orders as zfs does: sorting by the stamp would have given the other, which is what makes this fail.
	out, _ := r.f.run(context.Background(), nil, "list", "-Hp", "-t", "snapshot", "-d", "1", "-s", "creation", "-o", "name,creation", dsOf(ctA, mntA))
	lines := strings.Fields(string(out))
	if len(lines) < 2 || !strings.HasSuffix(lines[len(lines)-2], "@hourly-1") {
		t.Fatalf("the test's own control: sorted by stamp the newest is %v", lines)
	}
}

func TestPlanHoldsOnlyTheChosenVolumes(t *testing.T) {
	r := newRig(t)
	imgs, infos, err := r.h.Plan(context.Background(), nil, []string{mntA})
	if err != nil {
		t.Fatal(err)
	}
	if len(imgs) != 1 || imgs[0].Mount != mntA || imgs[0].Container != ctA || imgs[0].ContainerName != "web" || len(imgs[0].Stream) != 0 || infos[0].Bytes != 10 {
		t.Fatalf("%+v %+v", imgs, infos)
	}
	if r.f.did("send "+dsOf(ctA, mntA)) >= 0 {
		t.Fatal("a plan sends nothing")
	}
	var b strings.Builder
	if err := r.h.Send(context.Background(), imgs[0], &b); err != nil {
		t.Fatal(err)
	}
	if got := b.String()[len(plainHeader()):]; got != "hourly-2|original-A" {
		t.Fatalf("the stream is of the newest snapshot: %q", got)
	}
	// Control: the volume that was not chosen is neither read nor sent.
	for _, l := range r.f.log {
		if strings.Contains(l, mntB) {
			t.Fatalf("an unchosen volume was touched: %s", l)
		}
	}
}

func TestPlanRefusesWhatCannotGoIn(t *testing.T) {
	cases := []struct {
		name string
		prep func(r *rig)
		ids  []string
		want string
	}{
		{"no snapshot", func(r *rig) { r.f.ds[dsOf(ctB, mntB)].snaps = nil }, []string{mntA, mntB}, "no snapshot"},
		{"no dataset yet", func(r *rig) { delete(r.f.ds, dsOf(ctB, mntB)) }, []string{mntB}, "start the container once"},
		{"mount not in the config", func(r *rig) {}, []string{"01MNT0000000000000000000ZZ"}, "no such mount"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			c.prep(r)
			imgs, _, err := r.h.Plan(context.Background(), nil, c.ids)
			if err == nil || !strings.Contains(err.Error(), c.want) || imgs != nil {
				t.Fatalf("a backup that leaves out a chosen volume must be refused: %v %v", imgs, err)
			}
		})
	}
	// Positive control: with a snapshot and a dataset, the same call works.
	r := newRig(t)
	if _, _, err := r.h.Plan(context.Background(), nil, []string{mntA, mntB}); err != nil {
		t.Fatal(err)
	}
}

const filePass = "a passphrase for the tests"

// fileOf makes a backup file of the volumes as a box makes one: planned, then each sent into it.
func fileOf(t *testing.T, r *rig, ids ...string) []byte {
	t.Helper()
	imgs, _, err := r.h.Plan(context.Background(), nil, ids)
	if err != nil {
		t.Fatal(err)
	}
	var streams [][]byte
	for _, img := range imgs {
		var b bytes.Buffer
		if err := r.h.Send(context.Background(), img, &b); err != nil {
			t.Fatal(err)
		}
		streams = append(streams, b.Bytes())
	}
	return rawFile(t, imgs, streams)
}

// rawFile makes a streamed file of these volumes with these streams.
func rawFile(t *testing.T, imgs []backup.DatasetImage, streams [][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, _, err := backup.NewWriter(&buf, backup.Header{Box: "b", Revision: 1}, backup.Payload{Config: []byte(`{"x":1}`), Datasets: imgs}, filePass)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range streams {
		if _, err := w.Volume(func(o io.Writer) error { _, err := o.Write(s); return err }); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// restore restores a file as restore-datasets does: opened, its list read, its streams given in turn.
func restore(t *testing.T, r *rig, data []byte) (map[string]any, error) {
	t.Helper()
	f, err := backup.ReadFrom(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	p, err := f.Unlock(filePass)
	if err != nil {
		return nil, err // refused before the restore is asked: nothing can have changed
	}
	return r.h.Restore(context.Background(), nil, p.Datasets, f)
}

// leftovers is every restore- and replaced- dataset there is.
func (f *fakeZFS) leftovers() []string {
	var out []string
	for name := range f.ds {
		if strings.Contains(name, "/restore-") || strings.Contains(name, "/replaced-") {
			out = append(out, name)
		}
	}
	return out
}

func TestRestoreReplacesTheVolumeAndKeepsItsSettings(t *testing.T) {
	r := newRig(t)
	data := fileOf(t, r, mntA)
	ds := dsOf(ctA, mntA)
	r.f.ds[ds].data = "changed-after-the-backup"
	r.f.ds[ds].props["refquota"] = "2147483648" // the operator changed the quota since
	res, err := restore(t, r, data)
	if err != nil {
		t.Fatal(err, res)
	}
	if r.f.ds[ds] == nil || r.f.ds[ds].data != "original-A" {
		t.Fatalf("the volume holds %+v, want the backup's data", r.f.ds[ds])
	}
	for k, want := range map[string]string{"mountpoint": "/var/vol/a", "canmount": "noauto", "refquota": "2147483648", "flintwall:idbase": "100000"} {
		if got := r.f.ds[ds].props[k]; got != want {
			t.Fatalf("%s is %q after the restore, want the volume's own %q", k, got, want)
		}
	}
	if l := r.f.leftovers(); len(l) != 0 {
		t.Fatalf("left over: %v", l)
	}
	if len(r.stopped) != 1 || r.stopped[0] != "web" || len(r.started) != 1 || r.started[0] != "web" {
		t.Fatalf("stop %v start %v", r.stopped, r.started)
	}
	// The other container's volume is untouched, and its container is not stopped.
	if r.f.ds[dsOf(ctB, mntB)].data != "original-B" || slices.Contains(r.stopped, "db") {
		t.Fatalf("a container with no volume in the restore was touched: %v", r.stopped)
	}
}

func TestRestoreStartsOnlyWhatItStopped(t *testing.T) {
	r := newRig(t)
	data := fileOf(t, r, mntA, mntB)
	r.active["web"], r.active["db"] = true, false // db was stopped by its operator
	if _, err := restore(t, r, data); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(r.started, []string{"web"}) {
		t.Fatalf("started %v: a container that was not running is left stopped", r.started)
	}
	if !slices.Equal(r.stopped, []string{"db", "web"}) {
		t.Fatalf("stopped %v", r.stopped)
	}
	if r.f.ds[dsOf(ctB, mntB)].data != "original-B" || r.f.ds[dsOf(ctA, mntA)].data != "original-A" {
		t.Fatal("not restored")
	}
}

// The streams are received while the containers run, into datasets no container sees; a container is
// stopped only for the swap of its volumes, after the whole file has been read, and started after.
func TestRestoreReceivesFirstAndStopsOnlyForTheSwap(t *testing.T) {
	r := newRig(t)
	data := fileOf(t, r, mntA)
	var order []string
	r.h.Stop = func(_ context.Context, n string) (bool, error) {
		order = append(order, "stop:"+fmt.Sprint(len(r.f.log)))
		return true, nil
	}
	r.h.Start = func(_ context.Context, n string) error {
		order = append(order, "start:"+fmt.Sprint(len(r.f.log)))
		return nil
	}
	if _, err := restore(t, r, data); err != nil {
		t.Fatal(err)
	}
	if len(order) != 2 {
		t.Fatalf("the container was stopped and started as %v: want once each", order)
	}
	stopAt, _ := strconv.Atoi(strings.TrimPrefix(order[0], "stop:"))
	startAt, _ := strconv.Atoi(strings.TrimPrefix(order[1], "start:"))
	recv, unmount := r.f.did("receive"), r.f.did("unmount")
	firstRename := r.f.did("rename " + dsOf(ctA, mntA))
	if !(recv >= 0 && recv < stopAt && stopAt <= unmount && unmount < firstRename && firstRename < startAt && startAt == len(r.f.log)) {
		t.Fatalf("receive at %d, stop at %d, unmount at %d, rename at %d, start at %d of %d", recv, stopAt, unmount, firstRename, startAt, len(r.f.log))
	}
}

func TestRestoreChecksEverythingBeforeReadingAnything(t *testing.T) {
	r := newRig(t)
	data := fileOf(t, r, mntA, mntB)
	delete(r.f.ds, dsOf(ctB, mntB)) // db's dataset has gone, and where it mounts is not known
	v := r.vols[mntB]
	v.MountPoint = ""
	r.vols[mntB] = v
	res, err := restore(t, r, data)
	if err == nil || !strings.Contains(err.Error(), "no volume was restored") {
		t.Fatalf("%v %v", res, err)
	}
	if len(r.stopped) != 0 || r.f.did("receive") >= 0 || r.f.did("create") >= 0 || r.f.ds[dsOf(ctA, mntA)].data != "original-A" {
		t.Fatalf("a refused restore changed something: stopped %v log %v", r.stopped, r.f.log)
	}
	// A mount that left the config is refused the same way.
	r = newRig(t)
	data = fileOf(t, r, mntA)
	delete(r.vols, mntA)
	if _, err := restore(t, r, data); err == nil || len(r.stopped) != 0 || r.f.did("receive") >= 0 {
		t.Fatalf("a volume with no mount: %v", err)
	}
	// Leftovers of an earlier failed restore stop it, rather than being overwritten or confused.
	r = newRig(t)
	data = fileOf(t, r, mntA)
	r.f.add(pool+"/ct/"+ctA+"/restore-"+mntA, "stale", nil)
	if _, err := restore(t, r, data); err == nil || !strings.Contains(err.Error(), "left from an earlier restore") || r.f.did("receive") >= 0 {
		t.Fatalf("%v", err)
	}
}

func TestRestoreThatFailsLeavesTheVolumeAsItWas(t *testing.T) {
	steps := []struct {
		name    string
		fail    string
		stopped bool // the failure is after the container was stopped, so it is started again
	}{
		{"receive", "receive", false},
		{"the properties", "get -H -p", true},
		{"unmount", "unmount", true},
		{"the first rename", "rename " + dsOf(ctA, mntA) + " ", true},
		{"putting it in place", "rename " + pool + "/ct/" + ctA + "/restore-", true},
		{"carrying settings over", "set ", true},
	}
	for _, s := range steps {
		t.Run(s.name, func(t *testing.T) {
			r := newRig(t)
			data := fileOf(t, r, mntA)
			ds := dsOf(ctA, mntA)
			r.f.ds[ds].data = "live-data"
			r.f.fail[s.fail] = errors.New("zfs: boom")
			res, err := restore(t, r, data)
			if err == nil {
				t.Fatalf("a failed step must be an error: %v", res)
			}
			if r.f.ds[ds] == nil || r.f.ds[ds].data != "live-data" || r.f.ds[ds].props["mountpoint"] != "/var/vol/a" {
				t.Fatalf("the volume after a failure at %s: %+v", s.name, r.f.ds[ds])
			}
			if l := r.f.leftovers(); len(l) != 0 {
				t.Fatalf("%v left over after a failure", l)
			}
			want := []string{}
			if s.stopped {
				want = []string{"web"}
			}
			if !slices.Equal(r.started, want) && !(len(r.started) == 0 && len(want) == 0) {
				t.Fatalf("started %v, want %v", r.started, want)
			}
			if !s.stopped && len(r.stopped) != 0 {
				t.Fatalf("a container was stopped for a restore that failed before any swap: %v", r.stopped)
			}
		})
	}
}

func TestRestoreSaysWhatItCouldNotDestroy(t *testing.T) {
	r := newRig(t)
	data := fileOf(t, r, mntA)
	r.f.fail["destroy -r "+pool+"/ct/"+ctA+"/replaced-"] = errors.New("zfs destroy: dataset is busy")
	res, err := restore(t, r, data)
	if err != nil {
		t.Fatalf("the volume is restored, so this is no failure: %v", err)
	}
	left, _ := res["left"].([]string)
	if len(left) != 1 || !strings.Contains(left[0], "replaced-"+mntA) {
		t.Fatalf("%v", res)
	}
	if r.f.ds[dsOf(ctA, mntA)].data != "original-A" {
		t.Fatal("not restored")
	}
}

func TestRestoreWhenStopFails(t *testing.T) {
	r := newRig(t)
	data := fileOf(t, r, mntA)
	r.h.Stop = func(_ context.Context, n string) (bool, error) { return true, errors.New("did not stop") }
	if _, err := restore(t, r, data); err == nil {
		t.Fatal("a container that would not stop must fail the restore")
	}
	if r.f.did("unmount") >= 0 || r.f.did("rename") >= 0 || r.f.ds[dsOf(ctA, mntA)].data != "original-A" {
		t.Fatalf("a volume was touched under a running container: %v", r.f.log)
	}
	if l := r.f.leftovers(); len(l) != 0 {
		t.Fatalf("what was received is left: %v", l)
	}
	if !slices.Equal(r.started, []string{"web"}) {
		t.Fatalf("a container that may have been stopped is started again: %v", r.started)
	}
}

// A volume is received with none of the properties the stream carries that decide where it
// mounts, who may run what on it or whether it is shared: they come from the dataset's parent, as
// those of every other volume do. The control is the settings the old volume had set itself, which
// are still carried over.
func TestRestoreLeavesTheStreamsPropertiesOut(t *testing.T) {
	r := newRig(t)
	if _, err := restore(t, r, fileOf(t, r, mntA)); err != nil {
		t.Fatal(err)
	}
	i := r.f.did("receive")
	if i < 0 {
		t.Fatal("no receive")
	}
	recv := r.f.log[i]
	for _, p := range []string{"mountpoint", "setuid", "devices", "exec", "sharenfs", "sharesmb", "overlay"} {
		if !strings.Contains(recv, " -x "+p+" ") {
			t.Errorf("the receive keeps the stream's %s: %q", p, recv)
		}
	}
	if got := r.f.ds[dsOf(ctA, mntA)].props["mountpoint"]; got != "/var/vol/a" {
		t.Errorf("the volume's own mountpoint after the restore: %q", got)
	}
}

// Only a plain full send of one dataset is restored: a replication stream, which carries
// properties and child datasets, an incremental one and anything that is not a stream at all are
// refused before any container is stopped. The control is a plain stream, which restores.
func TestRestoreRefusesAStreamThatIsNotAPlainSend(t *testing.T) {
	for name, hdr := range map[string][]byte{
		"a replication stream": streamHeader(0x2F5bacbac, 2, 0),
		"an incremental one":   streamHeader(0x2F5bacbac, 1, 0xabcdef),
		"not a stream":         streamHeader(0x1111, 1, 0),
		"too short":            make([]byte, 20),
	} {
		r := newRig(t)
		imgs, _, _ := r.h.Plan(context.Background(), nil, []string{mntA})
		data := rawFile(t, imgs, [][]byte{append(append([]byte{}, hdr...), []byte("hourly-2|evil")...)})
		if _, err := restore(t, r, data); err == nil {
			t.Errorf("%s was restored", name)
		}
		if len(r.stopped) != 0 || r.f.did("receive") >= 0 {
			t.Errorf("%s: a container was stopped or a stream received: %v %v", name, r.stopped, r.f.log)
		}
		if r.f.ds[dsOf(ctA, mntA)].data != "original-A" {
			t.Errorf("%s: the volume changed", name)
		}
	}
	r := newRig(t)
	if _, err := restore(t, r, fileOf(t, r, mntA)); err != nil {
		t.Errorf("control, a plain stream: %v", err)
	}
}

// A damaged file restores nothing (A-2711): a cut one, one with a frame changed, or one whose
// second volume was dropped. Its first volume may already be received when the fault is found: that
// copy is destroyed, no container is stopped, and both volumes are as they were. The control is the
// same file whole.
func TestRestoreOfADamagedFileChangesNothing(t *testing.T) {
	r0 := newRig(t)
	good := fileOf(t, r0, mntA, mntB)
	keep := bytes.Clone(good)
	n := int(binary.BigEndian.Uint32(good[len(backup.Magic):]))
	head := len(backup.Magic) + 4 + n
	var frames [][]byte
	for rest := good[head:]; len(rest) > 0; {
		l := int(binary.BigEndian.Uint32(rest)) + 4
		frames = append(frames, rest[:l])
		rest = rest[l:]
	}
	if len(frames) != 4 { // payload, volume A, volume B, end
		t.Fatalf("%d frames", len(frames))
	}
	join := func(fs ...[]byte) []byte { return append(append([]byte{}, good[:head]...), bytes.Join(fs, nil)...) }
	flip := func(b []byte) []byte { c := append([]byte{}, b...); c[len(c)-3] ^= 1; return c }
	for name, data := range map[string][]byte{
		"cut before its end":        join(frames[0], frames[1], frames[2]),
		"cut inside a volume":       good[:head+len(frames[0])+len(frames[1])+40],
		"the second volume changed": join(frames[0], frames[1], flip(frames[2]), frames[3]),
		"the second volume dropped": join(frames[0], frames[1], frames[3]),
		"its end changed":           join(frames[0], frames[1], frames[2], flip(frames[3])),
		"the volumes swapped":       join(frames[0], frames[2], frames[1], frames[3]),
		"something after its end":   append(bytes.Clone(good), 0),
	} {
		r := newRig(t)
		r.f.ds[dsOf(ctA, mntA)].data, r.f.ds[dsOf(ctB, mntB)].data = "live-A", "live-B"
		res, err := restore(t, r, data)
		if err == nil {
			t.Errorf("%s: restored: %v", name, res)
			continue
		}
		if r.f.ds[dsOf(ctA, mntA)].data != "live-A" || r.f.ds[dsOf(ctB, mntB)].data != "live-B" {
			t.Errorf("%s: a volume changed", name)
		}
		if len(r.stopped) != 0 {
			t.Errorf("%s: containers were stopped: %v", name, r.stopped)
		}
		if l := r.f.leftovers(); len(l) != 0 {
			t.Errorf("%s: %v left over", name, l)
		}
	}
	if !bytes.Equal(good, keep) {
		t.Fatal("the test changed the good file")
	}
	r := newRig(t)
	if _, err := restore(t, r, good); err != nil || r.f.ds[dsOf(ctB, mntB)].data != "original-B" {
		t.Fatalf("control: %v", err)
	}
}

// A-2720. On a box whose container has never started, the volume's dataset, and the container's own,
// are missing: the restore makes them as the container host does (not mounted, mounted by the host
// where it mounts its volumes, no setuid, no devices) and fills the volume. A container that is not
// running is not started. When the file turns out damaged, what was made for it is taken away again.
func TestRestoreMakesAMissingVolume(t *testing.T) {
	fresh := func(r *rig) {
		for name := range r.f.ds {
			if strings.HasPrefix(name, pool+"/ct/"+ctA) {
				delete(r.f.ds, name)
			}
		}
		r.active["web"] = false
	}
	r := newRig(t)
	data := fileOf(t, r, mntA)
	fresh(r)
	res, err := restore(t, r, data)
	if err != nil {
		t.Fatal(err, res)
	}
	ds := dsOf(ctA, mntA)
	if r.f.ds[ds] == nil || r.f.ds[ds].data != "original-A" {
		t.Fatalf("the volume after a restore onto a box without it: %+v", r.f.ds[ds])
	}
	for k, want := range map[string]string{"canmount": "noauto", "mountpoint": "/var/vol/a", "setuid": "off", "devices": "off"} {
		if got := r.f.ds[ds].props[k]; got != want {
			t.Errorf("the made volume's %s is %q, want %q as the container host makes it", k, got, want)
		}
	}
	if got := r.f.ds[pool+"/ct/"+ctA]; got == nil || got.props["canmount"] != "off" {
		t.Errorf("the container's dataset: %+v", got)
	}
	if l := r.f.leftovers(); len(l) != 0 {
		t.Errorf("left over: %v", l)
	}
	if len(r.started) != 0 {
		t.Errorf("a container that was not running was started: %v", r.started)
	}
	if fmt.Sprint(res["restored"]) == "[]" || !strings.Contains(fmt.Sprint(res["restored"]), "made") {
		t.Errorf("result %v", res)
	}
	// A damaged file: the container's dataset made for the receive is taken away again.
	r = newRig(t)
	data = fileOf(t, r, mntA)
	fresh(r)
	if _, err := restore(t, r, data[:len(data)-5]); err == nil {
		t.Fatal("a cut file was restored")
	}
	for name := range r.f.ds {
		if strings.HasPrefix(name, pool+"/ct/"+ctA) {
			t.Errorf("%s is left after a refused restore", name)
		}
	}
	// Control for the deny below: the same box with the mount point not known is refused, made nothing.
	r = newRig(t)
	data = fileOf(t, r, mntA)
	fresh(r)
	v := r.vols[mntA]
	v.MountPoint = ""
	r.vols[mntA] = v
	if _, err := restore(t, r, data); err == nil || r.f.did("create") >= 0 {
		t.Fatalf("a missing volume with no mount point: %v %v", err, r.f.log)
	}
}

// The id base a snapshot recorded goes into the backup, read from the snapshot and not from the volume
// as it is now: the volume was moved to another range after the snapshot was taken (A-2744).
func TestPlanRecordsTheSnapshotsIDBase(t *testing.T) {
	r := newRig(t)
	r.f.ds[dsOf(ctA, mntA)].props["flintwall:idbase"] = "300000" // moved since the snapshot
	imgs, infos, err := r.h.Plan(context.Background(), nil, []string{mntA, mntB})
	if err != nil {
		t.Fatal(err)
	}
	if imgs[0].IDBase == nil || *imgs[0].IDBase != 100000 || infos[0].IDBase == nil {
		t.Fatalf("the snapshot's base is 100000: %+v", imgs[0])
	}
	// Control: a snapshot that recorded none gives none, not the volume's own.
	if imgs[1].IDBase != nil {
		t.Fatalf("a snapshot with no record has base %d in the backup", *imgs[1].IDBase)
	}
	// And it is in the file, and read back from it.
	data := fileOf(t, r, mntA, mntB)
	f, err := backup.ReadFrom(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	p, err := f.Unlock(filePass)
	if err != nil {
		t.Fatal(err)
	}
	if p.Datasets[0].IDBase == nil || *p.Datasets[0].IDBase != 100000 || p.Datasets[1].IDBase != nil {
		t.Fatalf("the file holds %+v / %+v", p.Datasets[0].IDBase, p.Datasets[1].IDBase)
	}
	// A record that is not a number refuses the volume.
	r.f.ds[dsOf(ctA, mntA)].snapProps["hourly-2"]["flintwall:idbase"] = "abc"
	if _, _, err := r.h.Plan(context.Background(), nil, []string{mntA}); err == nil || !strings.Contains(err.Error(), "not a number") {
		t.Fatalf("a base that is not a number: %v", err)
	}
}

// A restored volume records the backup's base, not the base of the volume it replaced, so the container
// host moves its files when the container's range here is another (A-2744). Tested on the volume that is
// there, and on a box where the volume is made.
func TestRestoreRecordsTheBackupsIDBase(t *testing.T) {
	r := newRig(t)
	data := fileOf(t, r, mntA) // made on a box where the range started at 100000
	ds := dsOf(ctA, mntA)
	r.f.ds[ds].props["flintwall:idbase"] = "300000" // this box's own range
	if _, err := restore(t, r, data); err != nil {
		t.Fatal(err)
	}
	if got := r.f.ds[ds].props["flintwall:idbase"]; got != "100000" {
		t.Fatalf("the restored volume records base %q, want the backup's 100000", got)
	}
	// A box with no dataset for it: made, then the same.
	r = newRig(t)
	data = fileOf(t, r, mntA)
	delete(r.f.ds, ds)
	delete(r.f.ds, pool+"/ct/"+ctA+"/vol")
	if _, err := restore(t, r, data); err != nil {
		t.Fatal(err)
	}
	if got := r.f.ds[ds].props["flintwall:idbase"]; got != "100000" {
		t.Fatalf("the made volume records base %q, want 100000", got)
	}
	// Control: a backup that recorded none leaves the volume with none, for the container host to take
	// as in its range, and not the replaced volume's.
	r = newRig(t)
	r.f.ds[ds].snapProps = nil
	data = fileOf(t, r, mntA)
	r.f.ds[ds].props["flintwall:idbase"] = "300000"
	if _, err := restore(t, r, data); err != nil {
		t.Fatal(err)
	}
	if got, has := r.f.ds[ds].props["flintwall:idbase"]; has {
		t.Fatalf("a backup with no record left the old volume's base %q", got)
	}
}

// A volume whose base cannot be recorded is not left restored with the wrong one: the old volume is put back.
func TestRestoreThatCannotRecordTheBaseLeavesTheVolumeAsItWas(t *testing.T) {
	r := newRig(t)
	data := fileOf(t, r, mntA)
	ds := dsOf(ctA, mntA)
	r.f.ds[ds].data = "live-data"
	r.f.fail["set flintwall:idbase"] = errors.New("zfs: boom")
	if _, err := restore(t, r, data); err == nil {
		t.Fatal("a restore that could not record the base succeeded")
	}
	if r.f.ds[ds] == nil || r.f.ds[ds].data != "live-data" || len(r.f.leftovers()) != 0 {
		t.Fatalf("the volume is %+v, left %v", r.f.ds[ds], r.f.leftovers())
	}
}

// The request ending between a swap's two renames (a closed session, Ctrl-C) no longer leaves no
// volume under its name: the swap runs on to its end under a context of its own. The Zfs here refuses a command
// under an ended context, as exec.CommandContext does, and ends the request right after the first rename.
// The control is the same restore with a request that never ends.
func TestRestoreRunsOnWhenTheRequestEndsBetweenTheRenames(t *testing.T) {
	for _, cancelIt := range []bool{false, true} {
		r := newRig(t)
		data := fileOf(t, r, mntA)
		ds := dsOf(ctA, mntA)
		r.f.ds[ds].data = "live-data"
		ctx, cancel := context.WithCancel(context.Background())
		inner := r.h.Zfs
		r.h.Zfs = func(c context.Context, in io.Reader, args ...string) ([]byte, error) {
			if c.Err() != nil {
				return nil, c.Err()
			}
			out, err := inner(c, in, args...)
			if cancelIt && len(args) > 2 && args[0] == "rename" && args[1] == ds {
				cancel()
			}
			return out, err
		}
		f, err := backup.ReadFrom(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		p, err := f.Unlock(filePass)
		if err != nil {
			t.Fatal(err)
		}
		res, err := r.h.Restore(ctx, nil, p.Datasets, f)
		if err != nil {
			t.Fatalf("cancelled=%v: %v %v", cancelIt, err, res)
		}
		if r.f.ds[ds] == nil || r.f.ds[ds].data != "original-A" {
			t.Errorf("cancelled=%v: the volume holds %+v", cancelIt, r.f.ds[ds])
		}
		if l := r.f.leftovers(); len(l) != 0 {
			t.Errorf("cancelled=%v: left over %v", cancelIt, l)
		}
	}
}

// A swap that was cut between its renames (power) left the data under replaced-<mount> and
// nothing under the volume. The next restore puts it back before it looks at anything, and the refusal for
// what is left says what each dataset holds. The control: with the volume present the leftovers are refused
// as before and the volume is not moved.
func TestRestoreAfterACutSwapPutsTheVolumeBack(t *testing.T) {
	r := newRig(t)
	data := fileOf(t, r, mntA)
	ds := dsOf(ctA, mntA)
	prev, tmp := pool+"/ct/"+ctA+"/replaced-"+mntA, pool+"/ct/"+ctA+"/restore-"+mntA
	// As the cut left it: the volume renamed aside, the received copy never put in place.
	r.f.ds[prev] = r.f.ds[ds]
	r.f.ds[prev].data = "live-data"
	delete(r.f.ds, ds)
	r.f.add(tmp, "original-A", map[string]string{})
	res, err := restore(t, r, data)
	if err == nil {
		t.Fatalf("a restore with a received copy left over went ahead: %v", res)
	}
	if r.f.ds[ds] == nil || r.f.ds[ds].data != "live-data" || r.f.ds[prev] != nil {
		t.Fatalf("the volume was not put back: %+v, replaced %+v", r.f.ds[ds], r.f.ds[prev])
	}
	if strings.Contains(err.Error(), "replaced-") || !strings.Contains(err.Error(), "a copy received by an earlier restore") {
		t.Errorf("the refusal names the wrong dataset or says nothing of what it holds: %v", err)
	}
	// And once the copy is gone, the restore goes through.
	delete(r.f.ds, tmp)
	if res, err := restore(t, r, data); err != nil || r.f.ds[ds].data != "original-A" {
		t.Fatalf("%v %v %+v", err, res, r.f.ds[ds])
	}

	// Control: the volume is there and replaced- is left beside it: refused, and the volume is not touched.
	r = newRig(t)
	data = fileOf(t, r, mntA)
	r.f.add(prev, "old", map[string]string{})
	r.f.ds[ds].data = "live-data"
	if _, err := restore(t, r, data); err == nil || !strings.Contains(err.Error(), "the volume's data from before an earlier restore") {
		t.Fatalf("control: %v", err)
	}
	if r.f.ds[ds].data != "live-data" || r.f.ds[prev] == nil {
		t.Errorf("control: the volume or the leftover was touched")
	}
}

// A restore that ends because its job's context ended still cleans up what it received, under a
// context of its own. The zfs wrapper refuses every command run under an ended context, as a real zfs
// that is started under one would, so the cleanup that used the job's context fails this test. Control:
// the same wrapper with a context that stays alive leaves nothing either.
func TestRestoreCleansUpAfterItsContextEnded(t *testing.T) {
	for _, end := range []bool{true, false} {
		r := newRig(t)
		data := fileOf(t, r, mntA)
		ctx, cancel := context.WithCancel(context.Background())
		r.h.Zfs = func(c context.Context, in io.Reader, args ...string) ([]byte, error) {
			if err := c.Err(); err != nil {
				return nil, err
			}
			out, err := r.f.run(c, in, args...)
			if args[0] == "receive" && err == nil {
				if end {
					cancel() // the job ends while the stream is in
				}
				return nil, errors.New("zfs receive: the stream was cut")
			}
			return out, err
		}
		f, err := backup.ReadFrom(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		p, err := f.Unlock(filePass)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.h.Restore(ctx, nil, p.Datasets, f); err == nil {
			t.Fatalf("end=%v: a cut receive must fail the restore", end)
		}
		if l := r.f.leftovers(); len(l) != 0 {
			t.Errorf("end=%v: left over after a restore that ended: %v", end, l)
		}
		cancel()
	}
}

// A destroy that fails is said, and the mark that names the live core is taken off the leftover.
func TestRestoreSaysWhatItCouldNotCleanUp(t *testing.T) {
	r := newRig(t)
	data := fileOf(t, r, mntA)
	r.h.Zfs = func(c context.Context, in io.Reader, args ...string) ([]byte, error) {
		out, err := r.f.run(c, in, args...)
		if args[0] == "receive" && err == nil {
			return nil, errors.New("zfs receive: the stream was cut")
		}
		return out, err
	}
	r.f.fail["destroy -r "+pool+"/ct/"+ctA+"/vol/restore-"] = errors.New("zfs destroy: dataset is busy")
	r.f.fail["destroy -r "+pool+"/ct/"+ctA+"/restore-"] = errors.New("zfs destroy: dataset is busy")
	res, err := restore(t, r, data)
	if err == nil || !strings.Contains(err.Error(), "could not be destroyed") {
		t.Fatalf("a leftover that could not be destroyed must be said: %v %v", err, res)
	}
	if r.f.did("inherit "+restoremark.Prop) < 0 {
		t.Errorf("the restore mark was not taken off the leftover: %v", r.f.log)
	}
}

// A restore that stops on its second volume says what it could not clean up of the first, which it had
// already received. Control: nothing is left over when every destroy works.
func TestRestoreAbortSaysWhatItCouldNotCleanUp(t *testing.T) {
	for _, broken := range []bool{true, false} {
		r := newRig(t)
		data := fileOf(t, r, mntA, mntB)
		n := 0
		r.h.Zfs = func(c context.Context, in io.Reader, args ...string) ([]byte, error) {
			out, err := r.f.run(c, in, args...)
			if args[0] == "receive" && err == nil {
				if n++; n == 2 {
					return nil, errors.New("zfs receive: the stream was cut")
				}
			}
			return out, err
		}
		if broken {
			r.f.fail["destroy -r "+pool+"/ct/"+ctA+"/restore-"+mntA] = errors.New("zfs destroy: dataset is busy")
		}
		_, err := restore(t, r, data)
		if err == nil {
			t.Fatal("a cut stream must fail the restore")
		}
		said := strings.Contains(err.Error(), "restore-"+mntA) && strings.Contains(err.Error(), "could not be destroyed")
		if said != broken {
			t.Errorf("broken=%v: the leftover said=%v: %v", broken, said, err)
		}
	}
}
