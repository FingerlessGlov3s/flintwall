//go:build linux

package box

import (
	"context"
	"strings"
	"testing"
)

// ESPs reads each ESP's partition GUID with the tool the image has (sgdisk), and what
// BusyBox's blkid prints (which the old code kept) is never taken for one. The runner answers with
// both tools' real text; the control is the sgdisk answer, which yields the GUID.
func TestESPsReadThePartitionGUIDFromSgdisk(t *testing.T) {
	const guid = "0A1B2C3D-4E5F-6789-ABCD-EF0123456789"
	run := func(_ context.Context, name string, args ...string) (string, error) {
		switch name {
		case "zpool":
			return "zroot\t10G\t1G\t9G\t-\t-\t0%\t10%\t1.00x\tONLINE\t-\n\tmirror-0\t10G\t1G\t9G\t-\t-\t0%\t10.0%\t-\tONLINE\n\t\t/dev/sda3\t10G\t-\t-\t-\t-\t-\t-\t-\tONLINE\n", nil
		case "sgdisk":
			if len(args) == 3 && args[0] == "-i" && args[1] == "1" && args[2] == "/dev/sda" {
				return "Partition GUID code: C12A7328-F81F-11D2-BA4B-00A0C93EC93B (EFI system partition)\nPartition unique GUID: " + guid + "\n", nil
			}
		case "blkid":
			return "/dev/sda1: UUID=\"1A2B-3C4D\" TYPE=\"vfat\"\n", nil
		}
		return "", nil
	}
	s := &LinuxSystem{Run: run}
	esps, err := s.ESPs()
	if err != nil || len(esps) != 1 {
		t.Fatalf("%v %+v", err, esps)
	}
	if esps[0].PartUUID != guid || strings.Contains(esps[0].PartUUID, "vfat") {
		t.Errorf("the GUID: %q", esps[0].PartUUID)
	}
}
