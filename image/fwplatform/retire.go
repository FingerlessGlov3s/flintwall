package main

import (
	"fmt"
	"path/filepath"
	"strings"
)

// retireProp is the user property on the pool's ROOT dataset that says a replaced disk's boot entry and
// boot menu files are still to be taken away: "<disk> <boot partition GUID>". A replace writes it, and
// retire-pending acts on it once the resilver has ended (A-3486): until then the old disk may be
// the only complete copy of the pool and the only thing that can start the box.
const retireProp = "org.flintwall:retire-boot"

// retireStep is what retire-pending does with a pending record.
type retireStep int

const (
	retireWait   retireStep = iota // the old disk is still in the pool and a replace is running
	retireCancel                   // the old disk is in the pool and nothing is replacing it: the replace was undone
	retireNow                      // the old disk has left the pool
)

// decideRetire reads the pool's state for a pending record. stillMember is whether the old disk's pool
// partition is listed, replacing whether zpool's status shows a replace in progress.
func decideRetire(stillMember, replacing bool) retireStep {
	switch {
	case !stillMember:
		return retireNow
	case replacing:
		return retireWait
	}
	return retireCancel
}

// parseRetire reads the property's value.
func parseRetire(v string) (disk, guid string, ok bool) {
	f := strings.Fields(v)
	if len(f) < 1 || len(f) > 2 || !diskRe.MatchString(f[0]) {
		return "", "", false
	}
	if len(f) == 2 {
		guid = f[1]
	}
	return f[0], guid, true
}

// retireRec is one replaced disk waiting for its boot files to go.
type retireRec struct{ disk, guid string }

// parseRetireList reads the property: one record, or several joined with ";", one for each replaced
// disk still waiting (A-4054). A record that is not a disk and a GUID is dropped from the list and
// reported, so one bad record does not hide the others.
func parseRetireList(v string) (recs []retireRec, bad []string) {
	for _, f := range strings.Split(v, ";") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if d, g, ok := parseRetire(f); ok {
			recs = append(recs, retireRec{d, g})
		} else {
			bad = append(bad, f)
		}
	}
	return recs, bad
}

func joinRetire(recs []retireRec) string {
	var out []string
	for _, r := range recs {
		out = append(out, strings.TrimSpace(r.disk+" "+r.guid))
	}
	return strings.Join(out, ";")
}

// markRetire records that disk's boot files are to go when the resilver has ended. It adds to the
// records already there, so a second replace during the first does not overwrite the first's mark; a
// record with the same GUID (the same disk) is replaced.
func markRetire(l *Log, disk, guid string) error {
	cur := ""
	if v, err := l.Output("zfs", "get", "-H", "-o", "value", retireProp, poolName+"/ROOT"); err == nil {
		cur = strings.TrimSpace(v)
	}
	return l.Run("zfs", "set", retireProp+"="+mergedRetire(cur, disk, guid), poolName+"/ROOT")
}

// mergedRetire is the property's value with disk's record added to what is there ("-" is nothing).
func mergedRetire(cur, disk, guid string) string {
	var recs []retireRec
	if cur != "-" {
		recs, _ = parseRetireList(cur)
	}
	kept := recs[:0]
	for _, r := range recs {
		if (guid != "" && r.guid == guid) || (guid == "" && r.disk == disk) {
			continue
		}
		kept = append(kept, r)
	}
	kept = append(kept, retireRec{disk, guid})
	return joinRetire(kept)
}

// diskByBootGUID finds the disk whose boot partition has the GUID now, whatever its kernel name is: a
// reboot during a resilver can swap the names of two disks, and the mark's name then is another disk's
// A variable so the test can say what the box has.
var diskByBootGUID = func(guid string) (string, bool) {
	part, err := filepath.EvalSymlinks("/dev/disk/by-partuuid/" + guid)
	if err != nil {
		return "", false
	}
	sys, err := filepath.EvalSymlinks("/sys/class/block/" + filepath.Base(part))
	if err != nil {
		return "", false
	}
	d := filepath.Base(filepath.Dir(sys))
	if !diskHere(d) {
		return "", false
	}
	return "/dev/" + d, true
}

// stepFor is what to do with one record. A record with a GUID is followed by the GUID to the disk that has
// it now; its name only stands for a record made before GUIDs were kept. A disk the box no longer has
// cannot be a member, so it is retired, unless a replace is still running (then the disk may be a moment
// away, as at an early boot, and the files wait).
func stepFor(r retireRec, members string, replacing bool, find func(string) (string, bool)) (retireStep, string) {
	disk := r.disk
	if r.guid != "" {
		d, ok := find(r.guid)
		if !ok {
			if replacing {
				return retireWait, r.disk
			}
			return retireNow, r.disk
		}
		disk = d
	}
	return decideRetire(poolHas(members, PartDevice(disk, 2)), replacing), disk
}

// retirePending takes the boot entry and boot menu files of each replaced disk away once its replace has
// finished, and drops the record. Nothing is pending: it does nothing.
func retirePending(l *Log) error {
	v, err := l.Output("zfs", "get", "-H", "-o", "value", retireProp, poolName+"/ROOT")
	if err != nil {
		return fmt.Errorf("the pending boot partition retirement could not be read: %w", err)
	}
	v = strings.TrimSpace(v)
	if v == "" || v == "-" {
		return nil
	}
	recs, bad := parseRetireList(v)
	for _, b := range bad {
		l.Say("the pending retirement %q is not a disk and a GUID: dropped", b)
	}
	if len(recs) == 0 {
		return nil
	}
	members, err := poolMembers(l)
	if err != nil {
		return err
	}
	status, err := l.Output("zpool", "status", poolName)
	if err != nil {
		return err
	}
	replacing := strings.Contains(status, "replacing")
	var keep []retireRec
	var now []retireRec
	var nowDisk []string
	for _, r := range recs {
		step, disk := stepFor(r, members, replacing, diskByBootGUID)
		switch step {
		case retireWait:
			l.Say("%s is still being replaced, so its boot entry and boot menu files stay until the resilver has ended", disk)
			keep = append(keep, r)
		case retireCancel:
			l.Say("%s is still in the pool and nothing is replacing it, so its boot entry and boot menu files stay", disk)
		default:
			now = append(now, r)
			nowDisk = append(nowDisk, disk)
		}
	}
	if len(now) > 0 {
		unlock, err := lockESPs("retire-pending")
		if err != nil {
			return err
		}
		defer unlock()
		for i, r := range now {
			disk := nowDisk[i]
			t := Target{Disk: disk, Vdev: PartDevice(disk, 2)}
			if diskHere(disk) {
				out, _ := l.Output("sgdisk", "-i", "1", disk)
				// A disk that took the name since is not the one: its files are not ours to take.
				if r.guid == "" || PartGUID(out) == r.guid {
					t.Present = true
				}
			}
			retireDisk(l, t, r.guid)
		}
	}
	if len(keep) == 0 {
		return l.Run("zfs", "inherit", retireProp, poolName+"/ROOT")
	}
	if len(keep) == len(recs) {
		return nil
	}
	return l.Run("zfs", "set", retireProp+"="+joinRetire(keep), poolName+"/ROOT")
}
