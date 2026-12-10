package main

import "testing"

// A-3486: a replaced disk's boot files wait for the end of the resilver.
func TestDecideRetire(t *testing.T) {
	for _, c := range []struct {
		member, replacing bool
		want              retireStep
	}{
		{true, true, retireWait},    // resilver running: the old disk may be the only bootable one
		{true, false, retireCancel}, // replace undone: the old disk is the pool's member, keep everything
		{false, false, retireNow},   // resilver ended, old disk out of the pool
		{false, true, retireNow},    // another replace is running, this disk has left
	} {
		if got := decideRetire(c.member, c.replacing); got != c.want {
			t.Errorf("member=%v replacing=%v: %v, want %v", c.member, c.replacing, got, c.want)
		}
	}
}

func TestParseRetire(t *testing.T) {
	d, g, ok := parseRetire("/dev/sdb 1c3a0000-0000-4000-8000-000000000001")
	if !ok || d != "/dev/sdb" || g == "" {
		t.Errorf("%q %q %v", d, g, ok)
	}
	if _, _, ok := parseRetire("/dev/sdb"); !ok {
		t.Error("a record with no GUID is still a disk")
	}
	for _, bad := range []string{"", "-rf /", "sdb", "/dev/sdb1 x y", "$(x)"} {
		if _, _, ok := parseRetire(bad); ok {
			t.Errorf("%q taken", bad)
		}
	}
}

// A-4054: the mark names the old disk by its boot partition's GUID, so a reboot during the
// resilver that swaps the two disks' kernel names does not make the old disk look like a member that
// nothing is replacing. The pool lists /dev/sdb2 (the NEW disk, which now has the old name); the old
// disk is /dev/sdc now. By name the old record reads "still a member, nothing replacing": cancelled, and
// the old disk keeps a boot entry for good. By GUID it is the old disk, which has left the pool.
func TestRetireFollowsTheGUIDWhenNamesMove(t *testing.T) {
	const guid = "1c3a0000-0000-4000-8000-000000000001"
	rec := retireRec{"/dev/sdb", guid}
	members := "zroot\n\t/dev/sdb2\n"
	find := func(g string) (string, bool) {
		if g == guid {
			return "/dev/sdc", true
		}
		return "", false
	}
	if step, disk := stepFor(rec, members, false, find); step != retireNow || disk != "/dev/sdc" {
		t.Errorf("names swapped, resilver ended: %v on %s, want retireNow on /dev/sdc", step, disk)
	}
	if step, _ := stepFor(rec, members, true, find); step != retireNow {
		t.Errorf("names swapped, another replace running, old disk out: %v", step)
	}
	// Control: the old disk is still a member under its new name, and a replace runs: wait.
	inPool := "zroot\n\t/dev/sdc2\n"
	if step, _ := stepFor(rec, inPool, true, find); step != retireWait {
		t.Errorf("control: still a member, replacing: %v", step)
	}
	// Control: an undone replace (the GUID's disk is a member, nothing replacing) keeps everything.
	if step, _ := stepFor(rec, inPool, false, find); step != retireCancel {
		t.Errorf("control: an undone replace: %v", step)
	}
	// By the old name alone (a record with no GUID) it is the name that counts, as it was.
	if step, _ := stepFor(retireRec{"/dev/sdb", ""}, members, false, find); step != retireCancel {
		t.Errorf("control: a record with no GUID goes by its name: %v", step)
	}
	// The disk is not there at all: retired when no replace runs, kept while one does.
	gone := func(string) (string, bool) { return "", false }
	if step, _ := stepFor(rec, members, false, gone); step != retireNow {
		t.Errorf("the old disk is gone: %v", step)
	}
	if step, _ := stepFor(rec, members, true, gone); step != retireWait {
		t.Errorf("the old disk is gone but a replace runs: %v", step)
	}
}

// One record for each replaced disk: a second replace during the first adds to the property.
func TestRetireListKeepsEveryDisk(t *testing.T) {
	recs, bad := parseRetireList("/dev/sdb 1c3a0000-0000-4000-8000-000000000001;/dev/sdc 1c3a0000-0000-4000-8000-000000000002;$(x)")
	if len(recs) != 2 || len(bad) != 1 || recs[1].disk != "/dev/sdc" {
		t.Fatalf("%+v %v", recs, bad)
	}
	if got := joinRetire(recs); got != "/dev/sdb 1c3a0000-0000-4000-8000-000000000001;/dev/sdc 1c3a0000-0000-4000-8000-000000000002" {
		t.Errorf("joined: %q", got)
	}
	// Control: a single record, as the property held before.
	if r, bad := parseRetireList("/dev/sdb"); len(r) != 1 || len(bad) != 0 || r[0].guid != "" {
		t.Errorf("a single record: %+v %v", r, bad)
	}
}

// A second replace during the first adds its record to the property, and a record for a disk already there
// (the same boot partition) is replaced, not doubled.
func TestMarkRetireAddsToTheRecords(t *testing.T) {
	const g1, g2 = "1c3a0000-0000-4000-8000-000000000001", "1c3a0000-0000-4000-8000-000000000002"
	one := mergedRetire("-", "/dev/sdb", g1)
	if one != "/dev/sdb "+g1 {
		t.Fatalf("the first mark: %q", one)
	}
	two := mergedRetire(one, "/dev/sdc", g2)
	if two != "/dev/sdb "+g1+";/dev/sdc "+g2 {
		t.Errorf("the second replace did not keep the first: %q", two)
	}
	// Control: the same disk marked again, under another name, is one record.
	if again := mergedRetire(two, "/dev/sdd", g1); again != "/dev/sdc "+g2+";/dev/sdd "+g1 {
		t.Errorf("the same boot partition twice: %q", again)
	}
	// Control: a value that is empty or garbage starts a list.
	if got := mergedRetire("", "/dev/sdb", g1); got != "/dev/sdb "+g1 {
		t.Errorf("from nothing: %q", got)
	}
}
