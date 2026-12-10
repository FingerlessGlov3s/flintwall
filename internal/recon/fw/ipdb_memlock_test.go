package fw

import "testing"

// IPDB-MEMLOCK-1: the helper locks the country and the AS file, each up to the cap on a database
// file, so the limit it is given must hold both at the cap: two files over 128 MiB each could not both
// be locked under 256 MiB, and the lock failed with errno 12 on every swap in the lab.
func TestHelperMayLockBothDatabasesAtTheirCap(t *testing.T) {
	if helperMemlock < 2*maxDatabaseBytes {
		t.Errorf("the helper may lock %d MiB, and two files at the cap are %d MiB", helperMemlock>>20, 2*maxDatabaseBytes>>20)
	}
	// The control: it is not unlimited, which would make the limit say nothing.
	if helperMemlock > 4*maxDatabaseBytes {
		t.Errorf("the helper may lock %d MiB: more than two files at the cap need", helperMemlock>>20)
	}
}
