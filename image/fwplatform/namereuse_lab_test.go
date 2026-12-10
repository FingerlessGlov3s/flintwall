//go:build linux

package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// Lab run, on a machine with ZFS and an unused pool named like the installer's, zroot, whose members were
// on /dev/sdc and /dev/sdd, with the member on sdd removed and a blank disk now called sdd:
//
//	FW_LAB_REUSE=1 ./fwplatform.test -test.run TestLabReusedName -test.v
//
// The listing as zpool gives it holds /dev/sdd1 for both; the corrected one lists the dead member by number.
func TestLabReusedName(t *testing.T) {
	if os.Getenv("FW_LAB_REUSE") == "" {
		t.Skip("FW_LAB_REUSE is not set")
	}
	pool := poolName
	raw, err := exec.Command("zpool", "list", "-vHP", pool).Output()
	if err != nil {
		t.Fatal(err)
	}
	fixed, err := poolMembers(NewLog(""))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("as zpool lists it:\n%s\ncorrected:\n%s", raw, fixed)
	if !strings.Contains(string(raw), "/dev/sdd1") {
		t.Fatal("the pool does not list the dead member's name: the lab is not set up")
	}
	if strings.Contains(fixed, "/dev/sdd1") {
		t.Error("the dead member is still listed by the name the new disk took")
	}
	if !strings.Contains(fixed, "/dev/sdc1") {
		t.Error("control: the live member was reclassified")
	}
}
