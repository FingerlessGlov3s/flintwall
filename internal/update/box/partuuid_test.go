package box

import "testing"

// The real text of both tools. The BusyBox blkid line is what the old code kept as the GUID;
// sgdisk's is what the image has to read it from.
func TestPartUUIDFromSgdisk(t *testing.T) {
	sg := "Partition GUID code: C12A7328-F81F-11D2-BA4B-00A0C93EC93B (EFI system partition)\n" +
		"Partition unique GUID: 0A1B2C3D-4E5F-6789-ABCD-EF0123456789\n" +
		"First sector: 2048 (at 1024.0 KiB)\n"
	if got := PartUUIDFromSgdisk(sg); got != "0A1B2C3D-4E5F-6789-ABCD-EF0123456789" {
		t.Fatalf("sgdisk: %q", got)
	}
	for _, bad := range []string{
		"/dev/sda1: UUID=\"1A2B-3C4D\" TYPE=\"vfat\"\n", // BusyBox blkid
		"", "Partition unique GUID: not-a-guid\n", "Could not read partition 1\n",
	} {
		if got := PartUUIDFromSgdisk(bad); got != "" {
			t.Errorf("%q is not a GUID: got %q", bad, got)
		}
	}
}
