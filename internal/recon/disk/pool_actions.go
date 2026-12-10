package disk

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/platform"
	"flintwall.org/flintwall/internal/tz"
)

// StatusPaths implements recon.StatusSource.
func (p *PoolSub) StatusPaths() []string { return []string{platform.DiskPath} }

// Status implements recon.StatusSource. The pool's tree, its datasets, its cache, its scan and its boot partitions
// are records with typed parts (A-4660), and a value the pool does not give, or that does not apply, is left out
// rather than sent as nothing.
func (p *PoolSub) Status(ctx context.Context, _ schema.EffRow) (map[string]any, error) {
	out := map[string]any{"layout": []map[string]any{}, "datasets": []map[string]any{}, "esp": []map[string]any{}}
	put := func(k, v string) {
		if v != "" {
			out[k] = v
		}
	}
	p.mu.Lock()
	put("busy", p.busy)
	sched, trimSched := p.set.Scrub, p.set.Trim
	trimFail, trimFailT, trimRan := p.trimFail, p.trimFailT, p.trimRan
	p.mu.Unlock()
	det, err := p.detail(ctx)
	if err != nil {
		return out, fmt.Errorf("the pool could not be read: %w", err)
	}
	put("state", strings.ToLower(det.State))
	put("status", det.Status)
	put("action", det.Action)
	put("data-errors", det.DataErrors)
	out["layout"] = vdevRecords(det.Devices, p.serialOf())
	sc := det.Scan
	switch {
	case sc.Function == "SCRUB" && sc.State == "FINISHED":
		out["last-scrub"] = fmt.Sprintf("finished %s, repaired %d bytes, %d errors", time.Unix(sc.End, 0).UTC().Format(time.RFC3339), sc.Repaired, sc.Errors)
	case sc.Function == "SCRUB" && sc.State == "CANCELED":
		out["last-scrub"] = "stopped " + time.Unix(sc.End, 0).UTC().Format(time.RFC3339)
	}
	prog := ""
	if sc.Total > 0 {
		prog = fmt.Sprintf("%d%% (%d of %d bytes)", sc.Examined*100/sc.Total, sc.Examined, sc.Total)
	}
	if sc.State == "SCANNING" && sc.Function == "SCRUB" {
		put("scrub-progress", prog)
	}
	if sc.State == "SCANNING" && sc.Function == "RESILVER" {
		put("resilver-progress", prog)
	}
	if r := ScanRecord(sc); r != nil {
		out["scan"] = r
	}
	put("next-scrub", NextScrub(sched, p.d.o.Now(), tz.Local()))
	put("next-trim", NextScrub(trimSched, p.d.o.Now(), tz.Local()))
	put("last-trim", LastTrim(det.Devices, trimFail, trimFailT, trimRan))
	if props, err := p.poolProps(ctx, "size", "allocated", "free", "fragmentation", "guid", "ashift", "compatibility"); err == nil {
		for _, k := range []string{"size", "allocated", "free", "fragmentation", "ashift"} {
			// A number zpool does not know it writes as -: left out, as a typed value not known is.
			if n, err := strconv.ParseInt(strings.TrimSuffix(props[k], "%"), 10, 64); err == nil {
				out[k] = n
			}
		}
		put("guid", props["guid"])
		put("compatibility", props["compatibility"])
	}
	if b, err := p.zfs(ctx, "list", "-Hp", "-r", "-o", "name,used,avail,quota,compressratio,usedbysnapshots", p.o.Pool+"/data"); err == nil || len(b) > 0 {
		out["datasets"] = DatasetRecords(string(b))
	}
	if a := p.arc(); a != nil {
		out["arc"] = a
	}
	// The cached reading, and its age: a read mounts every boot partition and hashes its files, which a
	// status read does not do each time (check-esp and sync-esp do).
	if st, err := p.esp(ctx, false); err == nil {
		out["esp"] = ESPRecords(st)
		put("esp-checked", p.espChecked())
	} else {
		out["esp-error"] = err.Error()
	}
	return out, nil
}

// vdevRecords is the pool's tree as the status's layout holds it: each device with its depth, its state, its
// error counts, and the serial of the drive it is on where the box has read one.
func vdevRecords(devs []Dev, serials map[string]string) []map[string]any {
	out := make([]map[string]any, 0, len(devs))
	for _, d := range devs {
		r := map[string]any{"name": d.Name, "depth": d.Depth, "read-errors": d.Read, "write-errors": d.Write, "checksum-errors": d.Checksum, "slow-ios": d.Slow}
		if d.State != "" {
			r["state"] = strings.ToLower(d.State)
		}
		if d.Type != "" {
			r["type"] = d.Type
		}
		for dev, s := range serials {
			// Not a prefix: /dev/sda is one of /dev/sdaa2. Not for a member zpool cannot open: the
			// name it lists may be another drive's by now, and that drive's serial is not the member's.
			if d.Path != "" && wholeDisk(d.Path) == dev && !memberMissing(d) {
				r["serial"] = s
			}
		}
		if d.Trim != "" {
			r["trim"] = strings.ToLower(d.Trim)
		}
		if d.TrimDone > 0 {
			r["trimmed"] = d.TrimDone
		}
		out = append(out, r)
	}
	return out
}

// ScanRecord is the pool's last or running scrub or resilver, or nil when it has had none.
func ScanRecord(sc Scan) map[string]any {
	fn, st := strings.ToLower(sc.Function), strings.ToLower(sc.State)
	if fn != "scrub" && fn != "resilver" {
		return nil
	}
	r := map[string]any{"function": fn, "repaired": sc.Repaired, "errors": sc.Errors}
	if st == "scanning" || st == "finished" || st == "canceled" {
		r["state"] = st
	}
	if sc.Start > 0 {
		r["started"] = schema.FormatTime(time.Unix(sc.Start, 0))
	}
	if sc.End > 0 && st != "scanning" {
		r["ended"] = schema.FormatTime(time.Unix(sc.End, 0))
	}
	if sc.Total > 0 {
		r["examined"], r["total"] = sc.Examined, sc.Total
		r["percent"] = min(100, sc.Examined*100/sc.Total)
		// A scan that finished has examined everything it was going to: ZFS counts what it meant to read at the
		// start (to_examine), and a pool that changed or had free space left out finishes a little under it, which
		// is not a scan that stopped at 98 per cent.
		if st == "finished" {
			r["percent"] = int64(100)
		}
	}
	return r
}

// DatasetRecords reads zfs list -Hp's name, used, avail, quota, compressratio and usedbysnapshots columns into the
// status's datasets. A quota of 0 is no quota and is left out; a column zfs gives as - is left out.
func DatasetRecords(list string) []map[string]any {
	out := []map[string]any{}
	for _, l := range strings.Split(list, "\n") {
		f := strings.Fields(l)
		if len(f) != 6 {
			continue
		}
		r := map[string]any{"name": f[0]}
		for i, k := range []string{"", "used", "available", "quota", "", "snapshot-space"} {
			if k == "" {
				continue
			}
			if n, err := strconv.ParseInt(f[i], 10, 64); err == nil && !(k == "quota" && n == 0) {
				r[k] = n
			}
		}
		if x, err := strconv.ParseFloat(strings.TrimSuffix(f[4], "x"), 64); err == nil {
			r["compression-ratio"] = math.Round(x*100) / 100
		}
		out = append(out, r)
	}
	return out
}

func (p *PoolSub) serialOf() map[string]string {
	p.d.mu.Lock()
	defer p.d.mu.Unlock()
	m := map[string]string{}
	for _, r := range p.d.readings {
		if r.Serial == "" {
			continue
		}
		for _, d := range r.Devices() {
			m[d] = r.Serial
		}
	}
	return m
}

// arc reads arcstats: size, target, maximum and hit rate. Nil when they cannot be read.
func (p *PoolSub) arc() map[string]any {
	b, err := os.ReadFile(p.o.ArcStats)
	if err != nil {
		return nil
	}
	return ArcRecord(string(b))
}

// ArcRecord is the cache's record from arcstats' text.
func ArcRecord(text string) map[string]any {
	v := map[string]int64{}
	for _, l := range strings.Split(text, "\n") {
		if f := strings.Fields(l); len(f) == 3 {
			if n, err := strconv.ParseInt(f[2], 10, 64); err == nil {
				v[f[0]] = n
			}
		}
	}
	r := map[string]any{"size": v["size"], "target": v["c"], "maximum": v["c_max"], "hits": v["hits"], "misses": v["misses"]}
	if t := v["hits"] + v["misses"]; t > 0 {
		r["hit-ratio"] = v["hits"] * 100 / t
	}
	return r
}

// ActionPaths implements recon.ActionSource.
func (p *PoolSub) ActionPaths() []string { return []string{platform.DiskPath} }

// ErrBusy is E-DISK-7.
func errBusy(running string) error {
	return asRefused(&schema.Problem{Severity: schema.SevError, Code: "E-DISK-7", Path: platform.DiskPath, ID: schema.SingletonID, Rule: "busy",
		Message: "another pool action is running (" + running + "): wait for it to end"})
}

func (p *PoolSub) begin(name string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.busy != "" {
		return errBusy(p.busy)
	}
	p.busy = name
	return nil
}

func (p *PoolSub) end() {
	p.mu.Lock()
	p.busy = ""
	p.mu.Unlock()
}

// ZpoolArgs builds the zpool command for an action, or refuses it. It is the whole of what an action
// asks of zpool, so a test reads the command and not a fake's side effect.
func ZpoolArgs(pool, name string, args map[string]any, partOf func(disk string) (string, error)) ([]string, error) {
	s := func(k string) string { v, _ := args[k].(string); return v }
	b := func(k string) bool { v, _ := args[k].(bool); return v }
	switch name {
	case "scrub":
		switch a := s("action"); a {
		case "", "start":
			return []string{"scrub", pool}, nil
		case "pause":
			return []string{"scrub", "-p", pool}, nil
		case "stop":
			return []string{"scrub", "-s", pool}, nil
		default:
			return nil, badArg("action", "E-DISK-9", "scrub action %q: start, pause or stop", a)
		}
	case "trim":
		switch a := s("action"); a {
		case "", "start":
			return []string{"trim", pool}, nil
		case "stop":
			return []string{"trim", "-s", pool}, nil
		default:
			return nil, badArg("action", "E-DISK-9", "trim action %q: start or stop", a)
		}
	case "clear":
		if d := s("disk"); d != "" {
			part, err := partOf(d)
			if err != nil {
				return nil, err
			}
			return []string{"clear", pool, part}, nil
		}
		return []string{"clear", pool}, nil
	case "offline":
		part, err := partOf(s("disk"))
		if err != nil {
			return nil, err
		}
		a := []string{"offline"}
		if b("temporary") {
			a = append(a, "-t")
		}
		return append(a, pool, part), nil
	case "online":
		part, err := partOf(s("disk"))
		if err != nil {
			return nil, err
		}
		a := []string{"online"}
		if b("expand") {
			a = append(a, "-e")
		}
		return append(a, pool, part), nil
	case "history":
		return []string{"history", pool}, nil
	}
	return nil, recon.ErrNoAction
}

// Action implements recon.ActionSource.
func (p *PoolSub) Action(ctx context.Context, _, name string, _ *schema.EffRow, _ string, args map[string]any) (map[string]any, error) {
	switch name {
	case "attach", "replace", "detach":
		return p.fwPlatform(ctx, name, args)
	case "wipe":
		return p.wipe(ctx, args)
	case "sync-esp":
		return p.syncESP(ctx)
	case "check-esp":
		return p.checkESP(ctx)
	}
	if err := p.begin(name); err != nil {
		return nil, err
	}
	defer p.end()
	zargs, err := ZpoolArgs(p.o.Pool, name, args, p.partOf(ctx))
	if err != nil {
		return nil, err
	}
	if name == "scrub" && len(zargs) == 2 {
		// A start while a resilver runs is zpool's own refusal; its words are passed on.
		p.advance(p.d.o.Now())
	}
	out, err := p.d.zpool(ctx, zargs...)
	if err != nil {
		return nil, fmt.Errorf("zpool %s: %s", strings.Join(zargs, " "), lastLine(out, err))
	}
	res := map[string]any{"ok": true}
	if name == "history" {
		res["history"] = string(out)
	}
	return res, nil
}

// partOf resolves a disk argument to the pool's partition on it: serial:<serial> through the readings,
// or a whole disk name as given (A-100).
func (p *PoolSub) partOf(ctx context.Context) func(string) (string, error) {
	return func(disk string) (string, error) {
		if disk == "" {
			return "", badArg("disk", "E-DISK-10", "name the disk")
		}
		cands := []string{disk} // an NVMe drive answers to its controller and to each namespace
		if ser, ok := strings.CutPrefix(disk, "serial:"); ok {
			p.d.mu.Lock()
			var found [][]string // the device names of each drive with the serial
			for _, r := range p.d.readings {
				if r.Serial == ser {
					found = append(found, r.Devices())
				}
			}
			p.d.mu.Unlock()
			switch len(found) {
			case 0:
				return "", badArg("disk", "E-DISK-6", "no disk with serial %s was there at the last reading", ser)
			case 1:
				cands = found[0]
			default:
				return "", badArg("disk", "E-DISK-6", "%d disks report the serial %s", len(found), ser)
			}
		}
		det, err := p.detail(ctx)
		if err != nil {
			return "", err
		}
		// A whole disk, named as fw-platform's own actions name one, and equal to the disk of a pool
		// device: not a prefix, which let "/dev/" name the pool's first disk.
		for _, c := range cands {
			if !wholeDiskRe.MatchString(c) {
				continue
			}
			for _, d := range det.Devices {
				if d.Path != "" && wholeDisk(d.Path) == c {
					return d.Path, nil
				}
			}
		}
		return "", badArg("disk", "E-DISK-6", "%s is not a disk of the pool", disk)
	}
}

// ErrWipeForce is E-DISK-8: a wipe destroys what is on the partition, so it is never taken without force.
func errWipeForce() error {
	return asArg(&schema.Problem{Severity: schema.SevError, Code: "E-DISK-8", Path: platform.DiskPath, ID: schema.SingletonID, Rule: "force",
		Message: "wipe destroys what is on the partition: set force=yes to go ahead"}, "force")
}

// wipe clears a partition the operator no longer needs (A-2373): fw-platform zeroes its first and last megabyte,
// after refusing a pool member, the running system's own partitions and anything mounted. It needs force, and
// it is in the audit log before anything is written, with the partition: a wipe that can't be recorded is not done.
func (p *PoolSub) wipe(ctx context.Context, args map[string]any) (map[string]any, error) {
	if p.o.FWPlatform == "" {
		return nil, unavailable("E-DISK-11", "wipe needs fw-platform to change the disks, and this daemon has none (--fw-platform)")
	}
	part, _ := args["partition"].(string)
	if part == "" {
		return nil, badArg("partition", "E-DISK-10", "name the partition")
	}
	if force, _ := args["force"].(bool); !force {
		return nil, errWipeForce()
	}
	if err := p.begin("wipe"); err != nil {
		return nil, err
	}
	defer p.end()
	if env := recon.ActionEnvFrom(ctx); env != nil && env.Audit != nil {
		if err := env.Audit("disk.wipe", platform.DiskPath, "wipe of "+part+": its first and last megabyte"); err != nil {
			return nil, fmt.Errorf("the wipe is not recorded in the audit log, so it was not done: %w", err)
		}
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Minute) // a started action finishes whoever is listening
	defer cancel()
	recon.Report(ctx, 0, 1, "steps", "clearing "+part)
	out, err := p.d.o.Exec(cctx, p.o.FWPlatform, "partition-wipe", part, "force")
	if err != nil {
		return nil, fmt.Errorf("fw-platform partition-wipe: %s", outOrErr(out, err))
	}
	recon.Report(ctx, 1, 1, "steps", "cleared "+part)
	return map[string]any{"log": string(out)}, nil
}

// fwPlatform runs the image's fw-platform as root for the actions that partition disks.
func (p *PoolSub) fwPlatform(ctx context.Context, name string, args map[string]any) (map[string]any, error) {
	if p.o.FWPlatform == "" {
		return nil, unavailable("E-DISK-11", "%s needs fw-platform to change the disks, and this daemon has none (--fw-platform)", name)
	}
	s := func(k string) string { v, _ := args[k].(string); return v }
	var argv []string
	switch name {
	case "attach":
		ex := s("existing")
		if ex == "" {
			// One disk in the pool: the only candidate.
			det, err := p.detail(ctx)
			if err != nil {
				return nil, err
			}
			var parts []string
			for _, d := range det.Devices {
				if strings.HasPrefix(d.Path, "/dev/") {
					parts = append(parts, d.Path)
				}
			}
			if len(parts) != 1 {
				return nil, badArg("existing", "E-DISK-6", "the pool has %d disks: name the one to mirror as existing=serial:<serial>", len(parts))
			}
			ex = wholeDisk(parts[0])
		}
		argv = []string{"disk-attach", ex, s("new")}
	case "replace":
		old, err := p.goneMember(ctx, s("old"))
		if err != nil {
			return nil, retag(err, "old")
		}
		argv = []string{"disk-replace", old, s("new")}
	case "detach":
		det, err := p.detail(ctx)
		if err != nil {
			return nil, err
		}
		if err := CheckLastDisk(det); err != nil {
			return nil, err
		}
		gone, err := p.goneMember(ctx, s("disk"))
		if err != nil {
			return nil, err
		}
		argv = []string{"disk-detach", gone}
	}
	if b, _ := args["force"].(bool); b && name != "detach" {
		argv = append(argv, "force")
	}
	// The drives on the list of lost ones that this member was on, to be dropped once it has left the pool.
	var leaving []string
	switch name {
	case "replace":
		leaving = p.lostBehind(ctx, s("old"))
	case "detach":
		leaving = p.lostBehind(ctx, s("disk"))
	}
	if err := p.begin(name); err != nil {
		return nil, err
	}
	defer p.end()
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Minute) // as the wipe: not the caller's cancel
	defer cancel()
	recon.Report(ctx, 0, 1, "steps", "running "+argv[0])
	out, err := p.d.o.Exec(cctx, p.o.FWPlatform, argv...)
	if err != nil {
		return nil, fmt.Errorf("fw-platform %s: %s", argv[0], outOrErr(out, err))
	}
	recon.Report(ctx, 1, 1, "steps", argv[0]+" done")
	p.d.dropLost(leaving)
	return map[string]any{"log": string(out)}, nil
}

// lostBehind are the serials of the lost drives a member named by serial, kernel name or number was on: what
// goes from the list of lost drives when the member leaves the pool, so a replaced drive is not counted
// against the next one's serial. A drive that is read now is not on the list.
func (p *PoolSub) lostBehind(ctx context.Context, arg string) []string {
	if ser, ok := strings.CutPrefix(arg, "serial:"); ok {
		return []string{ser}
	}
	disk := arg
	if guidName.MatchString(arg) {
		det, err := p.detail(ctx)
		if err != nil {
			return nil
		}
		disk = ""
		for _, d := range det.Devices {
			if d.Guid == arg && d.Path != "" {
				disk = wholeDisk(d.Path)
			}
		}
	}
	if !wholeDiskRe.MatchString(disk) {
		return nil
	}
	p.d.mu.Lock()
	defer p.d.mu.Unlock()
	var out []string
	for _, l := range p.d.lost {
		if slices.Contains(l.r.Devices(), disk) {
			out = append(out, l.r.Serial)
		}
	}
	return out
}

var wholeDiskRe = regexp.MustCompile(`^/dev/(sd[a-z]+|vd[a-z]+|xvd[a-z]+|nvme[0-9]+n[0-9]+|mmcblk[0-9]+)$`)

// wholeDisk turns a partition path into its disk: /dev/sda2 to /dev/sda, /dev/nvme0n1p2 to /dev/nvme0n1.
func wholeDisk(part string) string {
	p := strings.TrimRight(part, "0123456789")
	if strings.HasSuffix(p, "p") && (strings.Contains(p, "nvme") || strings.Contains(p, "mmcblk")) {
		p = strings.TrimSuffix(p, "p")
	}
	return p
}

// CheckLastDisk is E-DISK-3, from the pool as zpool lists it: with one disk in it, detach is refused
// here, before anything runs as root. A member that has gone from the machine is still a disk of the
// pool, with a path as zpool last had it, or with none and only a number.
func CheckLastDisk(det PoolDetail) error {
	n := 0
	for _, d := range det.Devices {
		if strings.HasPrefix(d.Path, "/dev/") || d.Type == "disk" {
			n++
		}
	}
	if n < 2 {
		return asRefused(&schema.Problem{Severity: schema.SevError, Code: "E-DISK-3", Path: platform.DiskPath, ID: schema.SingletonID, Rule: "last-disk",
			Message: "the pool has one disk, and detaching it would remove the pool's last copy"})
	}
	return nil
}

// memberMissing says whether zpool cannot open a member: the disk behind the path it lists may be gone, and
// the name another drive's.
func memberMissing(d Dev) bool { return d.State == "UNAVAIL" || d.State == "REMOVED" }

// goneMember turns serial:<serial> of a drive that has died into the pool member it was read as, which is what
// replace and detach can name once the kernel no longer lists the drive (A-2748). Any other argument, and a
// serial of a drive that is there or that the core never read, comes back unchanged for fw-platform to
// judge. It refuses when the serial is held by more than one lost drive, when no member of the pool was on
// that drive, when that member is not missing, and when the member has no path to tie it to the drive
// and more than one candidate is left. The member comes back as the number zpool lists for it when it has
// no name, else as its whole disk.
func (p *PoolSub) goneMember(ctx context.Context, arg string) (string, error) {
	ser, ok := strings.CutPrefix(arg, "serial:")
	if !ok {
		return arg, nil
	}
	look := func() (there bool, gone []lostDisk, held map[string]string) {
		p.d.mu.Lock()
		defer p.d.mu.Unlock()
		there = len(p.d.withSerial(ser)) > 0
		for _, l := range p.d.lost {
			if l.r.Serial == ser {
				gone = append(gone, l)
			}
		}
		held = map[string]string{} // device -> serial of the drive on it now
		for _, r := range p.d.readings {
			for _, d := range r.Devices() {
				held[d] = r.Serial
			}
		}
		return there, gone, held
	}
	there, gone, held := look()
	if len(gone) > 0 && !there {
		// The list of lost drives is as old as the last reading: a drive that was put back since is still
		// on it, and would be refused as a member that is not missing. Read the drives again before
		// judging a serial that is only on the list (DISK-GONE-STALE-1).
		p.d.read(ctx)
		there, gone, held = look()
	}
	if there || len(gone) == 0 {
		return arg, nil
	}
	if len(gone) > 1 {
		return "", badArg("disk", "E-DISK-6", "%d lost drives report the serial %s: name the member as the pool lists it", len(gone), ser)
	}
	devs := gone[0].r.Devices()
	dev := devs[0]
	det, err := p.detail(ctx)
	if err != nil {
		return "", err
	}
	missing := func(d Dev) bool { return d.State == "UNAVAIL" || d.State == "REMOVED" }
	var onIt, pathless []Dev
	for _, d := range det.Devices {
		switch {
		case d.Path != "" && slices.Contains(devs, wholeDisk(d.Path)):
			onIt = append(onIt, d)
		case d.Path == "" && d.Type == "disk":
			pathless = append(pathless, d)
		}
	}
	var m Dev
	switch {
	case len(onIt) == 1:
		m = onIt[0]
		if !missing(m) {
			return "", badArg("disk", "E-DISK-6", "serial %s was read as %s, and the pool member on it is %s, not missing: it is not replaced or detached by a serial that is no longer there", ser, dev, strings.ToLower(m.State))
		}
		if other, taken := heldOn(held, devs); taken {
			// The pool lists the dead member under a name another drive has now. The number names it
			// without doubt, and fw-platform tells the two apart by the labels.
			if guidName.MatchString(m.Guid) {
				return m.Guid, nil
			}
			return "", badArg("disk", "E-DISK-6", "serial %s was read as %s, and a different drive (%s) is on %s now: name the member as the pool lists it", ser, dev, other, dev)
		}
	case len(onIt) > 1:
		return "", badArg("disk", "E-DISK-6", "serial %s was read as %s, which holds %d members of the pool: name the one as the pool lists it", ser, dev, len(onIt))
	default:
		// The pool kept no path for the member. Only a pool with one such member and one lost drive
		// ties the two without a guess.
		var gonePathless []Dev
		for _, d := range pathless {
			if missing(d) {
				gonePathless = append(gonePathless, d)
			}
		}
		// Another lost drive counts against the tie only if it was on the name of a member the pool lists:
		// a stick or an installer disk that answered once and was taken out was never one.
		others := 0
		p.d.mu.Lock()
		for _, l := range p.d.lost {
			if l.r.Serial == ser {
				continue
			}
			for _, ld := range l.r.Devices() {
				for _, d := range det.Devices {
					if d.Path != "" && wholeDisk(d.Path) == ld {
						others++
					}
				}
			}
		}
		p.d.mu.Unlock()
		if len(gonePathless) != 1 || others != 0 {
			return "", badArg("disk", "E-DISK-6", "no member of the pool is listed on %s, where serial %s was read, and the members with no path (%d) cannot be tied to it: name the member as the pool lists it", dev, ser, len(gonePathless))
		}
		m = gonePathless[0]
	}
	if guidName.MatchString(m.Name) {
		return m.Name, nil
	}
	if m.Path != "" {
		return wholeDisk(m.Path), nil // the namespace for an NVMe drive, as the pool lists it
	}
	if len(devs) > 1 {
		return devs[1], nil
	}
	return dev, nil
}

// heldOn says which drive is on any of the device names now, if one is.
func heldOn(held map[string]string, devs []string) (string, bool) {
	for _, d := range devs {
		if ser, ok := held[d]; ok {
			return ser, true
		}
	}
	return "", false
}

var guidName = regexp.MustCompile(`^[0-9]{5,20}$`)

// outOrErr is what a program printed, or why it failed when it printed nothing, as a program stopped
// before its first word does.
// What it wrote on its standard error is in the *exec.ExitError, as Output keeps it, and is said as well:
// fw-platform gives its reason there, and a refusal before its first log line was "exit status 1" and nothing
// else (A-3150).
func outOrErr(out []byte, err error) string {
	var parts []string
	if t := strings.TrimSpace(string(out)); t != "" {
		parts = append(parts, t)
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if t := strings.TrimSpace(string(ee.Stderr)); t != "" {
			parts = append(parts, t)
		}
	}
	if len(parts) == 0 {
		return err.Error()
	}
	return strings.Join(parts, "\n")
}

// LastTrim says how the pool's last trim went, from the newest action zpool shows on a disk, and says so when
// the scheduled trim has failed since: "failed <time>: <why>", or "" when no trim has been seen.
func LastTrim(devs []Dev, fail string, failAt, ranAt time.Time) string {
	var newest int64
	var state string
	var done, errs int64
	for _, d := range devs {
		if !trimLeaf(d) || d.TrimUnsupported || d.TrimTime == 0 {
			continue
		}
		if d.TrimTime > newest {
			newest, state = d.TrimTime, strings.ToLower(d.Trim)
		}
		done += d.TrimDone
		errs += d.TrimErrors
	}
	seen := ""
	if newest > 0 {
		seen = fmt.Sprintf("%s %s, %d bytes trimmed, %d errors", state, time.Unix(newest, 0).UTC().Format(time.RFC3339), done, errs)
	}
	if fail != "" && failAt.After(time.Unix(newest, 0)) {
		return fmt.Sprintf("failed %s: %s", failAt.UTC().Format(time.RFC3339), fail)
	}
	return seen
}
