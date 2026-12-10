package main

import (
	"os"
	"strings"
	"testing"
)

// A member that left a running box is listed under the path it had, and a blank disk that took the
// name is not it. The listing the decisions are made from lists the dead member by its number. Controls: the
// new disk under another name, a member that is online, a member that is not online but whose own label is
// on the disk of that name, and a label that can't be read for a member that is online.
func TestAReusedNameIsToldFromTheDeadMember(t *testing.T) {
	byPath := "zroot\t1G\t1M\t1G\t-\t-\t1%\t0%\t1.00x\tDEGRADED\t-\n" +
		"\tmirror-0\t1G\t1M\t1G\t-\t-\t1%\t0%\t-\tDEGRADED\t-\n" +
		"\t/dev/sda2\t1G\t-\t-\t-\t-\t-\t-\t-\tONLINE\t-\n" +
		"\t/dev/sdb2\t1G\t-\t-\t-\t-\t-\t-\t-\tFAULTED\t-\n"
	byGUID := "zroot\t1G\t1M\t1G\t-\t-\t1%\t0%\t1.00x\tDEGRADED\t-\n" +
		"\tmirror-0\t1G\t1M\t1G\t-\t-\t1%\t0%\t-\tDEGRADED\t-\n" +
		"\t1111111111\t1G\t-\t-\t-\t-\t-\t-\t-\tONLINE\t-\n" +
		"\t2222222222\t1G\t-\t-\t-\t-\t-\t-\t-\tFAULTED\t-\n"
	blank := func(string) (string, labelResult) { return "", labelAbsent }
	got := markOnly(byPath, byGUID, allHere, blank)
	if poolDisksOf(got) != "/dev/sda" || !strings.Contains(got, "\t2222222222\t") || !strings.Contains(got, "\t/dev/sda2\t") {
		t.Errorf("a blank disk on the dead member's name: disks %q\n%s", poolDisksOf(got), got)
	}
	if g := poolGUIDs(got); !contains(g, "2222222222") {
		t.Errorf("the dead member can't be named by its number: %v", g)
	}
	// Control: the faulted member's own label is on the disk of that name, so it stays as listed.
	own := func(p string) (string, labelResult) {
		if p == "/dev/sdb2" {
			return "2222222222", labelGUID
		}
		return "", labelAbsent
	}
	if got := markOnly(byPath, byGUID, allHere, own); got != byPath {
		t.Errorf("a member's own disk was reclassified:\n%s", got)
	}
	// Control: an online member is never reclassified, whatever the label read says.
	allBlank := strings.Replace(byPath, "FAULTED", "ONLINE", 1)
	if got := markOnly(allBlank, byGUID, allHere, blank); got != allBlank {
		t.Errorf("an online member was reclassified:\n%s", got)
	}
	// Control: listings that do not line up are left as zpool gave them.
	if got := markOnly(byPath, byGUID+"\textra\n", allHere, blank); got != byPath {
		t.Error("listings of different length were rewritten")
	}
}

func poolDisksOf(listing string) string { return strings.Join(poolDisks(listing), " ") }

// allHere: every disk the listing names is on the machine, as when a new disk took the dead member's name.
func allHere(string) bool { return true }

// The reported fault, end to end through the resolvers: the new disk took the dead member's name /dev/sdb.
// Before the listing was corrected the new disk was refused as already in the pool, and the dead member's
// serial named the new disk's member.
func TestReplaceWorksWhenTheNewDiskTookTheDeadNamesName(t *testing.T) {
	byPath := "zroot\t1G\t1M\t1G\t-\t-\t1%\t0%\t1.00x\tDEGRADED\t-\n" +
		"\t/dev/sda2\t1G\t-\t-\t-\t-\t-\t-\t-\tONLINE\t-\n" +
		"\t/dev/sdb2\t1G\t-\t-\t-\t-\t-\t-\t-\tFAULTED\t-\n"
	byGUID := "zroot\t1G\t1M\t1G\t-\t-\t1%\t0%\t1.00x\tDEGRADED\t-\n" +
		"\t1111111111\t1G\t-\t-\t-\t-\t-\t-\t-\tONLINE\t-\n" +
		"\t2222222222\t1G\t-\t-\t-\t-\t-\t-\t-\tFAULTED\t-\n"
	disks := []DiskInfo{{Dev: "/dev/sda", Serial: "AAA", Bytes: 64 << 30}, {Dev: "/dev/sdb", Serial: "CCC", Bytes: 64 << 30}}
	blank := func(string) (string, labelResult) { return "", labelAbsent }
	fixed := markOnly(byPath, byGUID, allHere, blank)
	tgt, nw, err := ResolveReplace("2222222222", "serial:CCC", disks, poolDisks(fixed), poolGUIDs(fixed), 1<<30)
	if err != nil || tgt.Vdev != "2222222222" || nw != "/dev/sdb" {
		t.Errorf("replace by the dead member's number: %+v %q %v", tgt, nw, err)
	}
	// The fault as it was: the uncorrected listing refuses the new disk.
	if _, _, err := ResolveReplace("2222222222", "serial:CCC", disks, poolDisks(byPath), poolGUIDs(byPath), 1<<30); err == nil {
		t.Error("control: the uncorrected listing took the new disk")
	}
	// A detach by the new disk's serial no longer names the dead member.
	if _, err := ResolveMemberTarget("serial:CCC", disks, poolDisks(fixed), poolGUIDs(fixed)); err == nil {
		t.Error("the new disk's serial named a pool member")
	}
}

// A-3151, from the lab (OS test 30-disk-state, 2026-11-23): B (/dev/sdc) was pulled from the running box and
// C, blank, is /dev/sdb. The listings are zpool's own on that box. No disk has the name /dev/sdc, so the pool's
// /dev/sdc2 REMOVED is only B's, and the core names it so: disk-replace /dev/sdc serial:<C>. The correction
// for a reused name rewrote it to its number as well (no partition, so no label), and fw-platform answered
// "/dev/sdc isn't in the pool". Controls: the same listing with a disk now called /dev/sdc (a reused name)
// is still rewritten, and the member is still named by its number either way.
func TestAPulledMemberKeepsItsNameWhenNoDiskTookIt(t *testing.T) {
	byPath, err1 := os.ReadFile("testdata/pool-pulled-member-bypath.txt")
	byGUID, err2 := os.ReadFile("testdata/pool-pulled-member-byguid.txt")
	if err1 != nil || err2 != nil {
		t.Fatal(err1, err2)
	}
	const dead = "12119971905797002801"
	disks := []DiskInfo{{Dev: "/dev/sda", Serial: "FWLABSTATEAAA", Bytes: 64 << 30}, {Dev: "/dev/sdb", Serial: "FWLABSTATECCC", Bytes: 64 << 30}}
	here := func(d string) bool { return onBus(disks, d) }
	noPartition := func(string) (string, labelResult) { return "", labelAbsent }
	got := markOnly(string(byPath), string(byGUID), here, noPartition)
	if got != string(byPath) {
		t.Errorf("a pulled member whose name no disk has was rewritten:\n%s", got)
	}
	tgt, nw, err := ResolveReplace("/dev/sdc", "serial:FWLABSTATECCC", disks, poolDisks(got), poolGUIDs(got), 1<<30)
	if err != nil || tgt.Vdev != "/dev/sdc2" || tgt.Present || nw != "/dev/sdb" {
		t.Errorf("replace of the pulled member by its name: %+v %q %v", tgt, nw, err)
	}
	if _, err := ResolveMemberTarget("/dev/sdc", disks, poolDisks(got), poolGUIDs(got)); err != nil {
		t.Errorf("detach of the pulled member by its name: %v", err)
	}
	// The member's number names it too, from the by-number listing, as the core sends it for a reused name.
	if g := poolGUIDs(string(byGUID)); !contains(g, dead) {
		t.Errorf("the dead member's number is not listed: %v", g)
	}
	// Control: a disk now has the name /dev/sdc and carries no label of B: the name is reused, and is rewritten.
	reused := append(disks, DiskInfo{Dev: "/dev/sdc", Serial: "FWLABSTATEDDD", Bytes: 64 << 30})
	hereReused := func(d string) bool { return onBus(reused, d) }
	fixed := markOnly(string(byPath), string(byGUID), hereReused, noPartition)
	if poolDisksOf(fixed) != "/dev/sda" || !strings.Contains(fixed, "\t"+dead+"\t") {
		t.Errorf("control: a reused name was not rewritten: disks %q\n%s", poolDisksOf(fixed), fixed)
	}
	// Control: the online member on a disk that is here is untouched in both.
	if !strings.Contains(fixed, "\t/dev/sda2\t") {
		t.Errorf("control: the online member was rewritten:\n%s", fixed)
	}
}

// markOnly is markReusedNames' listing.
func markOnly(byPath, byGUID string, here func(string) bool, label func(string) (string, labelResult)) string {
	got, _ := markReusedNames(byPath, byGUID, here, label)
	return got
}
