// Package dataset puts container volumes into a backup and takes them out again (BACKUP-CT-1). A
// volume goes in as the `zfs send` stream of its newest snapshot, piped into the backup file (A-2710);
// a restore receives each stream, as the file gives it, into a dataset of its own while the container
// still runs, and only once the whole file has been read and authenticated swaps them in for the
// volumes while each container is stopped (A-2711). A restore that fails part-way leaves the volumes
// as they were. A volume whose dataset is missing, as on a box whose containers have never started,
// is created as the container host creates it and filled (A-2720).
package dataset

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/backup"
	"flintwall.org/flintwall/internal/container/restoremark"
	"flintwall.org/flintwall/internal/schema"
)

// Volume is one container mount that is a dataset, found from its row.
type Volume struct {
	MountID, MountName     string
	ContainerID, Container string // the container's id and its name
	Dataset                string
	// MountPoint is where the container host mounts the volume: a restore that finds the dataset
	// missing creates it with this, as the host would. Empty when not known, and then a missing
	// dataset is refused.
	MountPoint string
}

// Host is what the box gives this package. Every field is needed except Stop and Start, which are
// nil on a box with no container manager (a volume is then not mounted by anything).
type Host struct {
	// Zfs runs zfs with the arguments and returns its standard output. An error carries zfs's own
	// words. stdin is nil except for a receive.
	Zfs func(ctx context.Context, stdin io.Reader, args ...string) ([]byte, error)
	// ZfsOut runs zfs with its standard output going to stdout, as it comes: a send.
	ZfsOut func(ctx context.Context, stdout io.Writer, args ...string) error
	// Volume finds a mount row of the config and the dataset behind it.
	Volume func(cfg *schema.Effective, mountID string) (Volume, error)
	// Stop stops the container if it is running and waits for it, and says whether it was; Start
	// starts one Stop stopped.
	Stop  func(ctx context.Context, container string) (wasActive bool, err error)
	Start func(ctx context.Context, container string) error
}

// ExecZfs runs the zfs program at bin.
func ExecZfs(bin string) func(ctx context.Context, stdin io.Reader, args ...string) ([]byte, error) {
	return func(ctx context.Context, stdin io.Reader, args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, bin, args...)
		var out, errb bytes.Buffer
		cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, &out, &errb
		if err := cmd.Run(); err != nil {
			msg := strings.TrimSpace(errb.String())
			if msg == "" {
				msg = err.Error()
			}
			return out.Bytes(), fmt.Errorf("zfs %s: %s", args[0], firstLine(msg))
		}
		return out.Bytes(), nil
	}
}

// ExecZfsOut runs the zfs program at bin with its output streamed to stdout.
func ExecZfsOut(bin string) func(ctx context.Context, stdout io.Writer, args ...string) error {
	return func(ctx context.Context, stdout io.Writer, args ...string) error {
		cmd := exec.CommandContext(ctx, bin, args...)
		var errb bytes.Buffer
		cmd.Stdout, cmd.Stderr = stdout, &limited{b: &errb, n: 64 << 10}
		if err := cmd.Run(); err != nil {
			msg := strings.TrimSpace(errb.String())
			if msg == "" {
				msg = err.Error()
			}
			return fmt.Errorf("zfs %s: %s", args[0], firstLine(msg))
		}
		return nil
	}
}

// limited keeps the first n bytes written to it, so a program's errors can't fill memory.
type limited struct {
	b *bytes.Buffer
	n int
}

func (l *limited) Write(p []byte) (int, error) {
	if room := l.n - l.b.Len(); room > 0 {
		l.b.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

func firstLine(s string) string {
	s, _, _ = strings.Cut(strings.TrimSpace(s), "\n")
	return s
}

// Info is what a backup would hold of one volume, read now.
type Info struct {
	Volume
	Snapshot string    // the newest snapshot, as dataset@name
	Created  time.Time // when it was taken
	Bytes    int64     // the stream's size, as zfs estimates it
	IDBase   *int64    // the id base the snapshot recorded, nil when it recorded none
	Err      string    // why this volume can't go in a backup
}

// Line is the volume as status and the action results show it.
func (i Info) Line() string {
	name := i.Container + "/" + i.MountName
	if i.Err != "" {
		return fmt.Sprintf("%s: not usable: %s", name, i.Err)
	}
	return fmt.Sprintf("%s: %s, taken %s, %d bytes", name, i.Snapshot, i.Created.UTC().Format("2006-01-02T15:04:05Z"), i.Bytes)
}

// Preview reads, for each mount id, the snapshot a backup would send and the size of its stream. It
// changes nothing. A volume that can't go in has Err set.
func (h *Host) Preview(ctx context.Context, cfg *schema.Effective, ids []string) []Info {
	var out []Info
	for _, id := range ids {
		v, err := h.Volume(cfg, id)
		in := Info{Volume: v}
		if err != nil {
			in.MountID, in.Err = id, err.Error()
			out = append(out, in)
			continue
		}
		in.Snapshot, in.Created, in.Bytes, err = h.latest(ctx, v.Dataset)
		if err != nil {
			in.Err = err.Error()
		} else if in.IDBase, err = h.idBase(ctx, in.Snapshot); err != nil {
			in.Err = err.Error()
		}
		out = append(out, in)
	}
	return out
}

// idBase reads the id base a snapshot recorded: its own value of the property, so a volume moved to
// another range since is not mistaken for what the snapshot holds. A snapshot that recorded none gives nil.
func (h *Host) idBase(ctx context.Context, snap string) (*int64, error) {
	out, err := h.Zfs(ctx, nil, "get", "-H", "-o", "value", IDBaseProp, snap)
	if err != nil {
		return nil, err
	}
	v := strings.TrimSpace(string(out))
	if v == "" || v == "-" {
		return nil, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		return nil, fmt.Errorf("the snapshot records its id base as %q, which is not a number", v)
	}
	return &n, nil
}

// IDBaseProp is the user property the container host keeps on a volume: the first host id of the range
// its files are owned in. It is the host package's constant, written out so this package does not import
// the host (a test holds the two equal).
const IDBaseProp = "flintwall:idbase"

// latest is a dataset's newest snapshot and the size of a full stream of it.
func (h *Host) latest(ctx context.Context, ds string) (snap string, created time.Time, size int64, err error) {
	if _, err := h.Zfs(ctx, nil, "list", "-H", "-o", "name", "-t", "filesystem", ds); err != nil {
		return "", time.Time{}, 0, errors.New("its dataset is not there yet: start the container once")
	}
	// Newest is the last one taken, which is the order the pool wrote them in (createtxg), not the order of the
	// time stamped on them: one stamped while the clock was ahead would stay the newest until the clock passed it,
	// and every backup before then would hold that old state (A-4085).
	out, err := h.Zfs(ctx, nil, "list", "-Hp", "-t", "snapshot", "-d", "1", "-s", "createtxg", "-o", "name,creation", ds)
	if err != nil {
		return "", time.Time{}, 0, err
	}
	lines := strings.Fields(strings.TrimSpace(string(out)))
	if len(lines) < 2 {
		return "", time.Time{}, 0, errors.New("it has no snapshot: take one in /system/snapshot, or wait for the schedule")
	}
	snap = lines[len(lines)-2]
	sec, err := strconv.ParseInt(lines[len(lines)-1], 10, 64)
	if err != nil {
		return "", time.Time{}, 0, fmt.Errorf("zfs gave the snapshot's time as %q", lines[len(lines)-1])
	}
	est, err := h.Zfs(ctx, nil, "send", "-nP", snap)
	if err != nil {
		return "", time.Time{}, 0, err
	}
	for _, l := range strings.Split(string(est), "\n") {
		if f := strings.Split(strings.TrimSpace(l), "\t"); len(f) == 2 && f[0] == "size" {
			size, err = strconv.ParseInt(f[1], 10, 64)
			if err != nil {
				return "", time.Time{}, 0, fmt.Errorf("zfs gave the stream's size as %q", f[1])
			}
			return snap, time.Unix(sec, 0).UTC(), size, nil
		}
	}
	return "", time.Time{}, 0, errors.New("zfs did not say how big the stream is")
}

// Plan says what of the volumes a backup is to hold: each one's newest snapshot, as the payload
// lists it, and what zfs estimates its stream to be. Any volume that can't go in refuses the lot: a
// backup that leaves out a volume it was asked for would look like a good one. There is no limit on
// the size: the streams are piped into the file (A-2710), and the caller checks the disk has room.
func (h *Host) Plan(ctx context.Context, cfg *schema.Effective, ids []string) ([]backup.DatasetImage, []Info, error) {
	infos := h.Preview(ctx, cfg, ids)
	var imgs []backup.DatasetImage
	for _, in := range infos {
		if in.Err != "" {
			return nil, infos, fmt.Errorf("volume %s/%s: %s", in.Container, in.MountName, in.Err)
		}
		imgs = append(imgs, backup.DatasetImage{Mount: in.MountID, MountName: in.MountName, Container: in.ContainerID, ContainerName: in.Container,
			Dataset: in.Dataset, Snapshot: in.Snapshot, Created: in.Created, IDBase: in.IDBase})
	}
	return imgs, infos, nil
}

// Send writes the stream of one planned volume's snapshot to w, as zfs makes it.
func (h *Host) Send(ctx context.Context, img backup.DatasetImage, w io.Writer) error {
	if h.ZfsOut == nil {
		return errors.New("this box can't stream a volume")
	}
	if err := h.ZfsOut(ctx, w, "send", img.Snapshot); err != nil {
		return fmt.Errorf("volume %s/%s: %w", img.ContainerName, img.MountName, err)
	}
	return nil
}

// Restore puts the volumes of a backup back, into the mounts of the running config that have the same
// ids. imgs is the payload's list and src gives the streams in its order, each byte authenticated.
//
// Everything that can be checked without the streams is checked first, and a problem refuses the lot
// with nothing read or changed. Then each stream is received into a dataset of its own, restore-<mount>
// beside the volume, while its container still runs: nothing a container sees is touched. Only when
// src says the whole file was read and authentic are the received datasets swapped in, a container at
// a time, each stopped for its swaps and started again if it was running. A damaged or cut file, or a
// receive that fails, destroys what was received and changes nothing else (A-2711). A volume whose
// dataset is missing is created as the container host creates it, then filled the same way (A-2720).
// The dataset a swap replaces is destroyed last, and named in the result if that fails.
func (h *Host) Restore(ctx context.Context, cfg *schema.Effective, imgs []backup.DatasetImage, src backup.VolumeSource) (map[string]any, error) {
	type job struct {
		img          backup.DatasetImage
		vol          Volume
		parent       string
		tmp, prev    string
		create       bool // the volume's dataset is missing, and is created before the swap
		parentAbsent bool // and so is the container's own dataset, which the receive needs
	}
	var jobs []job
	var problems []string
	for _, img := range imgs {
		v, err := h.Volume(cfg, img.Mount)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s/%s: %v", img.ContainerName, img.MountName, err))
			continue
		}
		if v.ContainerID != img.Container {
			problems = append(problems, fmt.Sprintf("%s/%s: the mount is now on another container", img.ContainerName, img.MountName))
			continue
		}
		parent := path.Dir(path.Dir(v.Dataset)) // <pool>/ct/<id>
		j := job{img: img, vol: v, parent: parent, tmp: parent + "/restore-" + v.MountID, prev: parent + "/replaced-" + v.MountID}
		if _, err := h.Zfs(ctx, nil, "list", "-H", "-o", "name", "-t", "filesystem", v.Dataset); err != nil {
			if v.MountPoint == "" {
				problems = append(problems, fmt.Sprintf("%s/%s: its dataset is not there, and where the container mounts it is not known: let the container start once, then restore the volumes", v.Container, v.MountName))
				continue
			}
			j.create = true
			if _, err := h.Zfs(ctx, nil, "list", "-H", "-o", "name", "-t", "filesystem", parent); err != nil {
				j.parentAbsent = true
			}
		}
		// A swap that was cut between its two renames (power, or a request that ended before it was run
		// whole) leaves the volume's data under replaced-<mount> and nothing under the volume's name. It is
		// put back first, so the volume is what it was and nothing below says to destroy the only copy.
		if j.create {
			if _, err := h.Zfs(ctx, nil, "list", "-H", "-o", "name", j.prev); err == nil {
				if _, err := h.Zfs(ctx, nil, "rename", j.prev, v.Dataset); err != nil {
					problems = append(problems, fmt.Sprintf("%s/%s: %s holds the volume's data from a restore that was cut short, and putting it back failed: %v", v.Container, v.MountName, j.prev, err))
					continue
				}
				j.create, j.parentAbsent = false, false
			}
		}
		for _, left := range []string{j.tmp, j.prev} {
			if _, err := h.Zfs(ctx, nil, "list", "-H", "-o", "name", left); err == nil {
				what := "a copy received by an earlier restore, which never replaced the volume"
				if left == j.prev {
					what = "the volume's data from before an earlier restore"
				}
				problems = append(problems, fmt.Sprintf("%s/%s: %s is left from an earlier restore and holds %s: check the volume, then destroy it", v.Container, v.MountName, left, what))
			}
		}
		jobs = append(jobs, j)
	}
	if len(problems) > 0 {
		return map[string]any{"restored": []string{}, "problems": problems}, errors.New("no volume was restored: " + strings.Join(problems, "; "))
	}

	// Receive every stream, while the containers run. Nothing live is touched here.
	var received, parents []string
	abort := func(why error) (map[string]any, error) {
		problems := []string{why.Error()}
		for _, d := range received {
			if err := h.discard(ctx, d, true); err != nil {
				problems = append(problems, err.Error())
			}
		}
		for i := len(parents) - 1; i >= 0; i-- {
			if err := h.discard(ctx, parents[i], false); err != nil {
				problems = append(problems, err.Error())
			}
		}
		if len(problems) > 1 {
			why = fmt.Errorf("%w; %s", why, strings.Join(problems[1:], "; "))
		}
		return map[string]any{"restored": []string{}, "problems": problems}, fmt.Errorf("no volume was restored: %w", why)
	}
	for i, j := range jobs {
		idx, rd, err := src.Next()
		if err != nil {
			return abort(fmt.Errorf("reading the backup: %w", err))
		}
		if idx != i {
			return abort(fmt.Errorf("the backup gives volume %d where volume %d should be", idx+1, i+1))
		}
		if j.parentAbsent && !slices.Contains(parents, j.parent) {
			// As the container host makes it: not mounted, a parent only.
			if _, err := h.Zfs(ctx, nil, "create", "-o", "canmount=off", j.parent); err != nil {
				return abort(fmt.Errorf("%s/%s: making the container's dataset: %w", j.vol.Container, j.vol.MountName, err))
			}
			parents = append(parents, j.parent)
		}
		if err := h.receive(ctx, rd, j.tmp); err != nil {
			if derr := h.discard(ctx, j.tmp, true); derr != nil {
				err = fmt.Errorf("%w; %v", err, derr)
			}
			return abort(fmt.Errorf("%s/%s: %w", j.vol.Container, j.vol.MountName, err))
		}
		received = append(received, j.tmp)
	}
	// The whole file, to its end frame: until this says so, what was received is not used.
	if err := src.Finish(); err != nil {
		return abort(fmt.Errorf("reading the backup: %w", err))
	}

	// Containers in a fixed order, each stopped once, for its swaps only.
	var names []string
	byCT := map[string][]job{}
	for _, j := range jobs {
		if _, ok := byCT[j.vol.Container]; !ok {
			names = append(names, j.vol.Container)
		}
		byCT[j.vol.Container] = append(byCT[j.vol.Container], j)
	}
	sort.Strings(names)
	restored, failed, left := []string{}, []string{}, []string{}
	for _, name := range names {
		was := false
		if h.Stop != nil {
			var err error
			if was, err = h.Stop(ctx, name); err != nil {
				failed = append(failed, fmt.Sprintf("%s: could not be stopped: %v", name, err))
				for _, j := range byCT[name] {
					if derr := h.discard(ctx, j.tmp, true); derr != nil {
						left = append(left, derr.Error())
					}
				}
				if was && h.Start != nil {
					_ = h.Start(ctx, name)
				}
				continue
			}
		}
		for _, j := range byCT[name] {
			if j.create {
				// The container host's own command for a new volume (A-740); the swap then carries
				// these properties over to the received dataset, as for any volume.
				if _, err := h.Zfs(ctx, nil, "create", "-p", "-o", "canmount=noauto", "-o", "mountpoint="+j.vol.MountPoint,
					"-o", "setuid=off", "-o", "devices=off", j.vol.Dataset); err != nil {
					if derr := h.discard(ctx, j.tmp, true); derr != nil {
						left = append(left, derr.Error())
					}
					failed = append(failed, fmt.Sprintf("%s/%s: making its dataset: %v", j.vol.Container, j.vol.MountName, err))
					continue
				}
			}
			l, err := h.swap(ctx, j.vol, j.tmp, j.prev, j.img.IDBase)
			if l != "" {
				left = append(left, l)
			}
			if err != nil {
				if j.create {
					h.Zfs(ctx, nil, "destroy", j.vol.Dataset) // the empty one made above
				}
				failed = append(failed, fmt.Sprintf("%s/%s: %v", j.vol.Container, j.vol.MountName, err))
				continue
			}
			how := "from "
			if j.create {
				how = "made and filled from "
			}
			restored = append(restored, fmt.Sprintf("%s/%s: %s%s", j.vol.Container, j.vol.MountName, how, j.img.Snapshot))
		}
		if was && h.Start != nil {
			if err := h.Start(ctx, name); err != nil {
				failed = append(failed, fmt.Sprintf("%s: restored but did not start again: %v", name, err))
			}
		}
	}
	res := map[string]any{"restored": restored}
	if len(failed) > 0 {
		res["failed"] = failed
	}
	if len(left) > 0 {
		res["left"] = left
	}
	if len(failed) > 0 {
		return res, errors.New("not every volume was restored: " + strings.Join(failed, "; "))
	}
	return res, nil
}

// receive checks a stream's first record and receives it into tmp. Every byte of rd has been
// authenticated; one that fails ends rd with an error, which fails the receive. The stream is read to
// its end, so the next volume's starts where it should.
func (h *Host) receive(ctx context.Context, rd io.Reader, tmp string) error {
	head := make([]byte, beginLen)
	if n, err := io.ReadFull(rd, head); err != nil {
		if n < beginLen && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) {
			return errors.New("the stream in the backup is not a ZFS send stream")
		}
		return fmt.Errorf("reading the backup: %w", err)
	}
	if err := checkStream(head); err != nil {
		return err
	}
	// The received dataset is not mounted and will not be: the container mounts its volume itself.
	// None of the stream's own properties are taken (-x): where it mounts, who may run what on it and
	// whether it is shared are decided here, from the parent and the old volume's settings. A stream
	// made with properties would otherwise decide them.
	args := []string{"receive", "-u", "-o", "canmount=noauto"}
	if m := restoremark.Mine(); m != "" {
		// Names this process, so the container host can tell a restore that is receiving from one that was cut.
		args = append(args, "-o", restoremark.Prop+"="+m)
	}
	for _, p := range streamProps {
		args = append(args, "-x", p)
	}
	in := &watched{r: io.MultiReader(bytes.NewReader(head), rd)}
	if _, err := h.Zfs(ctx, in, append(args, tmp)...); err != nil {
		if in.err != nil {
			return fmt.Errorf("reading the backup: %w", in.err)
		}
		return fmt.Errorf("receiving the stream: %w", err)
	}
	if in.err != nil {
		return fmt.Errorf("reading the backup: %w", in.err)
	}
	// zfs stops at the stream's end record: anything the file has after it is read and checked.
	if _, err := io.Copy(io.Discard, rd); err != nil {
		return fmt.Errorf("reading the backup: %w", err)
	}
	return nil
}

// watched keeps the error its reader ended with, other than the end.
type watched struct {
	r   io.Reader
	err error
}

func (w *watched) Read(p []byte) (int, error) {
	n, err := w.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) && w.err == nil {
		w.err = err
	}
	return n, err
}

// swap puts a received dataset, tmp, in place of the volume. It returns the name of a dataset it
// left behind that the operator must destroy, or "". A failure puts the volume back as it was and
// destroys tmp.
func (h *Host) swap(ctx context.Context, v Volume, tmp, prev string, idBase *int64) (left string, err error) {
	// The request ending (a closed session, Ctrl-C) must not stop a swap half done: between the two renames
	// no dataset is under the volume's name, and the undo needs its commands to run too. The swap runs under
	// a context of its own, with its own limit.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), swapLimit)
	defer cancel()
	// What the volume carries on its own, to put on the new one: its mount point, quota and the rest.
	out, err := h.Zfs(ctx, nil, "get", "-H", "-p", "-s", "local", "-o", "property,value", "all", v.Dataset)
	if err != nil {
		h.Zfs(ctx, nil, "destroy", "-r", tmp)
		return "", fmt.Errorf("reading the volume's properties: %w", err)
	}
	var props []string
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if p, val, ok := strings.Cut(l, "\t"); ok && p != "" {
			props = append(props, p+"="+val)
		}
	}
	if m, err := h.Zfs(ctx, nil, "get", "-H", "-o", "value", "mounted", v.Dataset); err == nil && strings.TrimSpace(string(m)) == "yes" {
		if _, err := h.Zfs(ctx, nil, "unmount", v.Dataset); err != nil {
			h.Zfs(ctx, nil, "destroy", "-r", tmp)
			return "", fmt.Errorf("the volume is in use: %w", err)
		}
	}
	if _, err := h.Zfs(ctx, nil, "rename", v.Dataset, prev); err != nil {
		h.Zfs(ctx, nil, "destroy", "-r", tmp)
		return "", fmt.Errorf("setting the volume aside: %w", err)
	}
	// Put the old volume back and drop the received one.
	undo := func(placed bool) {
		if placed {
			h.Zfs(ctx, nil, "rename", v.Dataset, tmp)
		}
		h.Zfs(ctx, nil, "rename", prev, v.Dataset)
		h.Zfs(ctx, nil, "destroy", "-r", tmp)
	}
	if _, err := h.Zfs(ctx, nil, "rename", tmp, v.Dataset); err != nil {
		undo(false)
		return "", fmt.Errorf("putting the restored volume in place: %w", err)
	}
	if len(props) > 0 {
		if _, err := h.Zfs(ctx, nil, append(append([]string{"set"}, props...), v.Dataset)...); err != nil {
			undo(true)
			return "", fmt.Errorf("carrying the volume's settings over: %w", err)
		}
	}
	// The files are owned as the box that made the backup owned them, whatever the volume this replaced
	// recorded: the record is the backup's, or none when the backup has none, and the container host
	// then takes the files to be where it wants them (A-2744).
	if idBase != nil {
		_, err = h.Zfs(ctx, nil, "set", IDBaseProp+"="+strconv.FormatInt(*idBase, 10), v.Dataset)
	} else {
		_, err = h.Zfs(ctx, nil, "inherit", IDBaseProp, v.Dataset)
	}
	if err != nil {
		undo(true)
		return "", fmt.Errorf("recording the volume's id base: %w", err)
	}
	if _, err := h.Zfs(ctx, nil, "destroy", "-r", prev); err != nil {
		// The volume is restored; what is left is the old one, which the operator is told about.
		return fmt.Sprintf("%s (the volume before the restore; destroy it when not needed: %v)", prev, err), nil
	}
	return "", nil
}

// discard destroys a dataset a restore made and no longer wants. It runs under a context of its own, which
// the end of the request does not end: a restore that stopped because its job's context ended must still
// clean up. A failed destroy is returned, not dropped, and the mark that names this process as the one
// restoring is taken off the leftover, so that the container host lists it as an orphan for the destroy
// action instead of holding it for a restore that is over.
func (h *Host) discard(ctx context.Context, ds string, recursive bool) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), swapLimit)
	defer cancel()
	args := []string{"destroy"}
	if recursive {
		args = append(args, "-r")
	}
	_, err := h.Zfs(ctx, nil, append(args, ds)...)
	if err == nil {
		return nil
	}
	if _, lerr := h.Zfs(ctx, nil, "list", "-H", "-o", "name", ds); lerr != nil {
		return nil // it was never made, or is gone
	}
	if _, ierr := h.Zfs(ctx, nil, "inherit", restoremark.Prop, ds); ierr != nil {
		return fmt.Errorf("%s is left from a restore that ended, could not be destroyed (%v) and still carries its mark: destroy it by hand", ds, err)
	}
	return fmt.Errorf("%s is left from a restore that ended and could not be destroyed (%v): destroy it with the destroy action", ds, err)
}

// swapLimit is how long one volume's swap may take once it has begun, whatever becomes of the request.
const swapLimit = 5 * time.Minute

// streamProps are the properties a received volume never takes from its stream.
var streamProps = []string{"mountpoint", "setuid", "devices", "exec", "sharenfs", "sharesmb", "overlay"}

// beginLen is the begin record: its header, the fields, and the snapshot's name.
const beginLen = 312

// checkStream says whether a stream is a plain full send of one dataset, from its first record: the
// begin record with the stream's magic, a plain (not replication) stream, and no incremental source.
// A replication stream carries properties and child datasets, which this restore does not take.
func checkStream(stream []byte) error {
	const (
		magic       = 0x2F5bacbac
		substream   = 1 // the stream's header type, in the low two bits of the version word
		offVersion  = 16
		offFromGUID = 48
	)
	if len(stream) < beginLen {
		return errors.New("the stream in the backup is not a ZFS send stream")
	}
	var order binary.ByteOrder = binary.LittleEndian
	if order.Uint64(stream[8:]) != magic {
		order = binary.BigEndian
		if order.Uint64(stream[8:]) != magic {
			return errors.New("the stream in the backup is not a ZFS send stream")
		}
	}
	if order.Uint64(stream[offVersion:])&3 != substream {
		return errors.New("the stream in the backup is a replication stream, which carries properties and other datasets: only a plain send of one volume is restored")
	}
	if order.Uint64(stream[offFromGUID:]) != 0 {
		return errors.New("the stream in the backup is incremental: only a full send of one volume is restored")
	}
	return nil
}
