package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/testbox"
)

// A member whose label could not be read is not "another disk's". Only a positive answer (no partition
// on the disk of that name, or a label that names another vdev) rewrites the listing. A faulted member on its own
// disk, whose reads fail, stays listed by its path, and its disk stays among the pool's. The controls: the same
// member with no partition is rewritten (the blank disk), and so is one whose label names another vdev.
func TestAMemberWhoseLabelCannotBeReadStaysListedByItsPath(t *testing.T) {
	byPath := "zroot\t1G\t1M\t1G\t-\t-\t1%\t0%\t1.00x\tDEGRADED\t-\n" +
		"\t/dev/sda2\t1G\t-\t-\t-\t-\t-\t-\t-\tONLINE\t-\n" +
		"\t/dev/sdb2\t1G\t-\t-\t-\t-\t-\t-\t-\tFAULTED\t-\n"
	byGUID := "zroot\t1G\t1M\t1G\t-\t-\t1%\t0%\t1.00x\tDEGRADED\t-\n" +
		"\t1111111111\t1G\t-\t-\t-\t-\t-\t-\t-\tONLINE\t-\n" +
		"\t2222222222\t1G\t-\t-\t-\t-\t-\t-\t-\tFAULTED\t-\n"
	disks := []DiskInfo{{Dev: "/dev/sda", Serial: "AAA", Bytes: 64 << 30}, {Dev: "/dev/sdb", Serial: "BBB", Bytes: 64 << 30}}
	unread := func(string) (string, labelResult) { return "", labelUnread }
	got, left := markReusedNames(byPath, byGUID, allHere, unread)
	if got != byPath {
		t.Errorf("a member whose label could not be read was rewritten:\n%s", got)
	}
	if len(left) != 1 || left[0] != "/dev/sdb2" {
		t.Errorf("the unread member is not named for the log: %v", left)
	}
	if d := poolDisksOf(got); d != "/dev/sda /dev/sdb" {
		t.Errorf("the faulted member's disk left the pool's disks: %q", d)
	}
	// Its disk is still the pool's, so it is not taken as a new disk, and its serial still names the member.
	if _, err := ResolveMemberTarget("serial:BBB", disks, poolDisks(got), poolGUIDs(got)); err != nil {
		t.Errorf("the faulted member on its own disk cannot be named by its serial: %v", err)
	}
	if _, err := resolveNewDisk("serial:BBB", disks, poolDisks(got), 1<<30); err == nil {
		t.Error("the pool's faulted member was accepted as a new disk")
	}
	// Control: no partition on that name, a positive answer: the blank disk, rewritten.
	absent := func(string) (string, labelResult) { return "", labelAbsent }
	fixed, left := markReusedNames(byPath, byGUID, allHere, absent)
	if fixed == byPath || !strings.Contains(fixed, "\t2222222222\t") || len(left) != 0 {
		t.Errorf("control: a disk with no partition was not told from the member:\n%s", fixed)
	}
	if _, err := ResolveMemberTarget("serial:BBB", disks, poolDisks(fixed), poolGUIDs(fixed)); err == nil {
		t.Error("control: the new disk's serial named the dead member")
	}
	// Control: a label that names another vdev is a positive answer too.
	other := func(string) (string, labelResult) { return "3333333333", labelGUID }
	if fixed, _ := markReusedNames(byPath, byGUID, allHere, other); !strings.Contains(fixed, "\t2222222222\t") {
		t.Errorf("control: a label naming another vdev was not told from the member:\n%s", fixed)
	}
	// Control: its own label keeps it as listed, and nothing is said to be unread.
	own := func(string) (string, labelResult) { return "2222222222", labelGUID }
	if same, left := markReusedNames(byPath, byGUID, allHere, own); same != byPath || len(left) != 0 {
		t.Errorf("control: a member's own label was taken for another disk's")
	}
}

// readLabelGUID's answer on a path that is not there is a positive one.
func TestReadLabelGUIDMissingPartitionIsAbsent(t *testing.T) {
	if _, res := readLabelGUID(filepath.Join(t.TempDir(), "sdb2")); res != labelAbsent {
		t.Errorf("a partition that is not there: %v", res)
	}
}

// zdb -l's words, as captured on a lab VM (A-3296): a blank device, one that errors on every read, one that reads
// in its first megabyte and errors after, one too short, and a labelled one. Only the blank one is "no label".
func TestParseLabelOutputTellsNoLabelFromUnreadable(t *testing.T) {
	unpack := "failed to unpack label 0\nfailed to unpack label 1\nfailed to unpack label 2\nfailed to unpack label 3\n"
	read := "failed to read label 0\nfailed to read label 1\nfailed to read label 2\nfailed to read label 3\n"
	half := "failed to read label 2\nfailed to read label 3\nfailed to unpack label 0\nfailed to unpack label 1\n"
	labelled := "------------------------------------\nLABEL 0\n------------------------------------\n    version: 5000\n    name: 'tank'\n    guid: 2222222222\n    vdev_children: 1\n"
	for _, c := range []struct {
		name, out, guid string
		want            labelResult
	}{
		{"blank device", unpack, "", labelAbsent},
		{"every read fails", read, "", labelUnread},
		{"readable then failing", half, "", labelUnread},
		{"device too short", read, "", labelUnread},
		{"one read failure among unpacks", "failed to unpack label 0\nfailed to unpack label 1\nfailed to unpack label 2\nfailed to read label 3\n", "", labelUnread},
		{"four labels said empty and a read failure beside them", unpack + "failed to read label 3\n", "", labelUnread},
		{"only three labels said empty", "failed to unpack label 0\nfailed to unpack label 1\nfailed to unpack label 2\n", "", labelUnread},
		{"silence", "", "", labelUnread},
		{"words not known", "something new\n", "", labelUnread},
		{"a member's label", labelled, "2222222222", labelGUID},
		{"a member's label with failures after", labelled + read, "2222222222", labelGUID},
	} {
		if g, r := parseLabelOutput(c.out); r != c.want || g != c.guid {
			t.Errorf("%s: %q %v, want %q %v", c.name, g, r, c.guid, c.want)
		}
	}
}

// A disk that has a partition table and no ZFS label, on a dead member's name, is a new disk and is let go from
// the member's place; a disk whose label read fails stays the member's (A-3296). Both through markReusedNames with
// the label answers parseLabelOutput gives for zdb's words.
func TestNoLabelDiskIsNewAndUnreadableIsKept(t *testing.T) {
	byPath := "tank\t-\t-\t-\t-\t-\t-\t-\t-\tDEGRADED\n\t/dev/sdb2\t-\t-\t-\t-\t-\t-\t-\t-\tUNAVAIL"
	byGUID := "tank\t-\t-\t-\t-\t-\t-\t-\t-\tDEGRADED\n\t2222222222\t-\t-\t-\t-\t-\t-\t-\t-\tUNAVAIL"
	here := func(string) bool { return true }
	answer := func(out string) func(string) (string, labelResult) {
		return func(string) (string, labelResult) { return parseLabelOutput(out) }
	}
	blank := "failed to unpack label 0\nfailed to unpack label 1\nfailed to unpack label 2\nfailed to unpack label 3\n"
	bad := "failed to read label 0\nfailed to read label 1\nfailed to read label 2\nfailed to read label 3\n"
	if got, left := markReusedNames(byPath, byGUID, here, answer(blank)); !strings.Contains(got, "\t2222222222\t") || len(left) != 0 {
		t.Errorf("a disk with no label stayed the member's:\n%s %v", got, left)
	}
	if got, left := markReusedNames(byPath, byGUID, here, answer(bad)); got != byPath || len(left) != 1 {
		t.Errorf("a disk whose label read fails was let go:\n%s %v", got, left)
	}
	own := "    guid: 2222222222\n"
	if got, left := markReusedNames(byPath, byGUID, here, answer(own)); got != byPath || len(left) != 0 {
		t.Errorf("control: the member's own label was let go:\n%s %v", got, left)
	}
}

// An answer file with the same key twice is refused, whatever the comments, as is a first config's key
// list: the core keeps a key once and refuses the whole first config for a second row of it, and the box has no
// user. The core's own loader is fed what the installer writes. The controls: two different keys are two rows.
func TestTheSameKeyTwiceIsNotInstalled(t *testing.T) {
	keyBody := strings.Fields(goodKey)[1]
	same := "ssh-ed25519 " + keyBody + " second@example"
	other := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGNl4LbcVsM6xTMHCZQNQE4n1kA3WJ9m6o4W7WmQXYbY other@example"
	answer := func(keys ...string) string {
		var b strings.Builder
		b.WriteString("answer-version=1\naction=dry-run\ndisks=/dev/sda\nadmin-password-hash=" + goodHash + "\n")
		for _, k := range keys {
			b.WriteString("admin-ssh-key=" + k + "\n")
		}
		return b.String()
	}
	if _, err := ParseAnswer(strings.NewReader(answer(goodKey, same))); err == nil || !strings.Contains(err.Error(), "same key twice") {
		t.Errorf("the same key twice with another comment: %v", err)
	}
	if _, err := ParseAnswer(strings.NewReader(answer(goodKey, goodKey))); err == nil {
		t.Error("the same key twice with the same comment was accepted")
	}
	if _, err := ParseAnswer(strings.NewReader(answer(goodKey, other))); err != nil {
		if strings.Contains(err.Error(), "twice") {
			t.Errorf("control: two different keys were taken for one: %v", err)
		} else {
			t.Fatalf("the control (two different keys) was refused for another reason, so the test cannot go on: %v", err)
		}
	}
	// The first config's list: once.
	u, err := FirstUserFrom("none", "none", goodKey+"\n"+same+"\n", goodHash)
	if err != nil {
		t.Fatal(err)
	}
	if len(u.Keys) != 1 {
		t.Errorf("the same key twice made %d rows", len(u.Keys))
	}
	// The core accepts what the installer wrote with the key given twice, which it refused before. The test
	// box has the system objects only, so the rows of the others (the firewall, the IP settings) are left out.
	cfg, err := FirstConfig("none", "fw", "none", u)
	if err != nil {
		t.Fatal(err)
	}
	cfg = onlyUserRows(t, cfg, nil)
	b := testbox.New(t)
	if _, err := b.Engine.FirstConfig(context.Background(), func() ([]byte, error) { return cfg, nil }); err != nil {
		t.Errorf("the core refused the first config the installer wrote: %v", err)
	}
	// Control, the fault itself: two rows for one key are refused by the core's own loader.
	dup := onlyUserRows(t, cfg, func(r map[string]any) []map[string]any {
		if r["path"] == "/system/user/ssh-key" {
			r2 := map[string]any{"path": r["path"], "fields": map[string]any{}}
			for k, v := range r["fields"].(map[string]any) {
				r2["fields"].(map[string]any)[k] = v
			}
			r2["fields"].(map[string]any)["key"] = same
			return []map[string]any{r, r2}
		}
		return []map[string]any{r}
	})
	b2 := testbox.New(t)
	if _, err := b2.Engine.FirstConfig(context.Background(), func() ([]byte, error) { return dup, nil }); err == nil {
		t.Error("control: the core took a first config with the same key in two rows, so the test proves nothing")
	}
}

// onlyUserRows keeps the identity and user rows of a first config, and maps each through expand when it is given.
func onlyUserRows(t *testing.T, cfg []byte, expand func(map[string]any) []map[string]any) []byte {
	t.Helper()
	var doc struct {
		Format string           `json:"format"`
		Rows   []map[string]any `json:"rows"`
	}
	if err := json.Unmarshal(cfg, &doc); err != nil {
		t.Fatal(err)
	}
	var keep []map[string]any
	for _, r := range doc.Rows {
		switch r["path"] {
		case "/system/identity", "/system/user", "/system/user/ssh-key":
			if expand != nil {
				keep = append(keep, expand(r)...)
			} else {
				keep = append(keep, r)
			}
		}
	}
	out, err := json.Marshal(map[string]any{"format": doc.Format, "rows": keep})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// DISK-GONE-ENTRY-1: the entries of ours that start from a boot partition no disk has are orphans, and only
// those. The controls: the entry of a partition that is there, an entry that is not ours (even on a GUID nobody
// has), and an entry that names no GPT partition, are all kept.
func TestOrphanBootEntriesAreOnlyOursOnAGoneDisk(t *testing.T) {
	out := `BootCurrent: 0001
BootOrder: 0001,0002,0003,0004,0005
Boot0001* Flintwall disk 1	HD(1,GPT,11111111-aaaa-bbbb-cccc-000000000001,0x800,0x100000)/File(\EFI\ZBM\ZFSBOOTMENU.EFI)
Boot0002* Flintwall disk 2	HD(1,GPT,22222222-AAAA-BBBB-CCCC-000000000002,0x800,0x100000)/File(\EFI\ZBM\ZFSBOOTMENU.EFI)
Boot0003* Flintwall disk 3	HD(1,GPT,33333333-aaaa-bbbb-cccc-000000000003,0x800,0x100000)/File(\EFI\ZBM\ZFSBOOTMENU.EFI)
Boot0004* Other system	HD(1,GPT,44444444-aaaa-bbbb-cccc-000000000004,0x800,0x100000)/File(\EFI\BOOT\BOOTX64.EFI)
Boot0005* UEFI PXE	MAC(001122334455,1)
Boot0006* Flintwall disk 6	VenHw(99e275e7-75a0-4b37-a2e6-c5385e6c00cb)
`
	entries, _ := ParseBootEntries(out)
	present := map[string]bool{"11111111-aaaa-bbbb-cccc-000000000001": true, "22222222-aaaa-bbbb-cccc-000000000002": true}
	got := OrphanEntries(entries, present)
	if len(got) != 1 || got[0].Num != "0003" {
		t.Errorf("the orphans of two disks that are there: %v", got)
	}
	// With the third disk there too, nothing is an orphan: the entry is not an orphan by its number alone.
	present["33333333-aaaa-bbbb-cccc-000000000003"] = true
	if got := OrphanEntries(entries, present); len(got) != 0 {
		t.Errorf("control: with every disk of ours there, %v were taken for orphans", got)
	}
	// With none known, ours are all orphans but a foreign entry and one with no partition are still kept.
	got = OrphanEntries(entries, map[string]bool{})
	if len(got) != 3 || got[0].Num != "0001" || got[2].Num != "0003" {
		t.Errorf("with no disk known: %v", got)
	}
}

// The installer's default port reads the same way as the core's.
func TestFirstSerialPortPrefersBuiltIn(t *testing.T) {
	add := func(sys, name, typ string) {
		d := filepath.Join(sys, "class", "tty", name)
		_ = os.MkdirAll(filepath.Join(d, "device", "driver"), 0o755)
		if typ != "" {
			_ = os.WriteFile(filepath.Join(d, "type"), []byte(typ+"\n"), 0o644)
		}
	}
	sys := t.TempDir()
	add(sys, "ttyS0", "4")
	add(sys, "ttyACM0", "")
	if got := firstSerialPort(sys); got != "ttyS0" {
		t.Errorf("with a CDC-ACM port beside ttyS0: %s", got)
	}
	usb := t.TempDir()
	add(usb, "ttyACM0", "")
	if got := firstSerialPort(usb); got != "ttyACM0" {
		t.Errorf("control, USB only: %s", got)
	}
}
