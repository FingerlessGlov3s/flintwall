package system_test

import "testing"

// E-BAK-8: backup-datasets names a mount that is memory. A mount of type dataset, and no mount at all,
// are the near misses (T-LINT-1/2).
func TestBackupDatasetsNeedsDatasetMounts(t *testing.T) {
	const ct, mDS, mMem = "01J0000000000000000000CT01", "01J0000000000000000000MD01", "01J0000000000000000000MM01"
	rows := func(chosen string) []row {
		return []row{
			{"/container", ct, map[string]any{"name": "web"}},
			{"/container/mount", mDS, map[string]any{"container": ct, "name": "data", "destination": "/data", "type": "dataset"}},
			{"/container/mount", mMem, map[string]any{"container": ct, "name": "scratch", "destination": "/scratch", "type": "tmpfs"}},
			{"/system/backup", "singleton", map[string]any{"passphrase": "secret:01J0000000000000000000KEY1", "backup-datasets": []any{chosen}}},
		}
	}
	if !has(lint(t, rows(mMem)...), "E-BAK-8") {
		t.Error("a tmpfs mount in backup-datasets was accepted")
	}
	if has(lint(t, rows(mDS)...), "E-BAK-8") {
		t.Error("a dataset mount in backup-datasets was refused")
	}
}
