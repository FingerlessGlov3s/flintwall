package host

import (
	"testing"

	"flintwall.org/flintwall/internal/backup/dataset"
)

// The backup package writes the id-base property's name out so it need not import this package; the two
// must be the same word, or a backup records one property and the host reads another (A-2744).
func TestIDBasePropertyNameIsTheBackupsToo(t *testing.T) {
	if IDBaseProp != dataset.IDBaseProp {
		t.Fatalf("the host reads %q and the backup records %q", IDBaseProp, dataset.IDBaseProp)
	}
}
