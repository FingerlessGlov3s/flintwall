package snapshot

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/store"
)

// restoreConfig hands a config snapshot's last applied tree to the engine, which stages it in a
// candidate through the commit pipeline (A-1420). Nothing is rolled back on the dataset: the running
// config keeps running until the candidate is committed.
func (s *Subsystem) restoreConfig(ctx context.Context, sn Snap, candidate, ack string) (map[string]any, error) {
	env := recon.ActionEnvFrom(ctx)
	if env == nil || env.RestoreSnapshotConfig == nil {
		return nil, fmt.Errorf("no way back to the engine to stage the config")
	}
	read := s.o.ReadTree
	if read == nil {
		read = s.readTree
	}
	rev, tree, err := read(ctx, sn)
	if recon.IsActionRefusal(err) {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("reading the config in %s: %w", sn.Name, err)
	}
	out, err := env.RestoreSnapshotConfig(candidate, sn.Name, tree, ack)
	if err != nil {
		return nil, err
	}
	out["snapshot"] = sn.Full()
	out["snapshot-revision"] = rev
	return out, nil
}

// readTree reads the snapshot's read-only copy of the config dataset, under the dataset's mount
// point. A boot environment other than the running one has its config dataset unmounted, and its
// snapshots are not read.
func (s *Subsystem) readTree(ctx context.Context, sn Snap) (int, []byte, error) {
	out, err := s.zfs(ctx, "get", "-H", "-o", "value", "mountpoint,mounted", sn.Dataset)
	if err != nil {
		return 0, nil, fmt.Errorf("zfs get: %s", firstLine(out, err))
	}
	f := strings.Fields(string(out))
	if len(f) < 2 || f[1] != "yes" || f[0] == "none" || f[0] == "legacy" || f[0] == "-" {
		return 0, nil, recon.Refused("E-SNAP-8", "%s is not mounted, so its snapshots can't be read: only the running boot environment's config can be restored", sn.Dataset)
	}
	r, err := store.LastApplied(filepath.Join(f[0], ".zfs", "snapshot", sn.Name, "config", "commits"))
	if err != nil {
		return 0, nil, err
	}
	return r.Rev, r.Snapshot, nil
}
