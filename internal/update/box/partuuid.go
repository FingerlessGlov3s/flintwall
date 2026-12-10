package box

import "regexp"

var guidRe = regexp.MustCompile(`^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$`)

var sgdiskGUIDRe = regexp.MustCompile(`(?m)^Partition unique GUID:\s*(\S+)\s*$`)

// PartUUIDFromSgdisk reads a partition's GUID from the output of `sgdisk -i <n> <disk>`. Anything that
// is not a GUID is unknown, which is empty: the image's blkid is BusyBox's and prints no bare
// PARTUUID, and its text must never stand for one.
func PartUUIDFromSgdisk(out string) string {
	m := sgdiskGUIDRe.FindStringSubmatch(out)
	if m == nil || !guidRe.MatchString(m[1]) {
		return ""
	}
	return m[1]
}
