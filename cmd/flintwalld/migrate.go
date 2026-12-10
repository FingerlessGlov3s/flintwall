package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"flintwall.org/flintwall/internal/addon/host"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/store"
)

// migrateMain is `flintwalld migrate --root=<dir>`, which fw-update runs from a new boot
// environment, in a chroot, on the config cloned for it (A-601). It reads the running revision as
// this build would at its first boot: the same migrations, the same strict decoding, and the same
// refusal of a newer schema. A config this build can't read stops the update before the reboot,
// naming the path, row and field (03-config-and-commit.md). The stored files aren't changed:
// migrations run on read, as for a rollback across an upgrade.
func migrateMain(args []string, out io.Writer) int {
	fs := flag.NewFlagSet("migrate", flag.ContinueOnError)
	root := fs.String("root", "/var/lib/flintwall", "the config's root, as --root is for the daemon")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if err := migrate(*root, out); err != nil {
		fmt.Fprintln(out, "migrate:", err)
		return 1
	}
	return 0
}

func migrate(root string, out io.Writer) error {
	reg, cfg, rev, err := readRunning(root)
	var nothing *nothingCommitted
	if errors.As(err, &nothing) {
		fmt.Fprintln(out, "migrate: "+nothing.Error())
		return nil
	}
	if err != nil {
		var bad *unreadable
		if errors.As(err, &bad) {
			for _, p := range bad.problems {
				fmt.Fprintf(out, "migrate: revision %d: %s %s %s %s: %s\n", rev, p.Code, p.Path, p.ID, p.Field, p.Message)
			}
		}
		return err
	}
	n := 0
	for _, path := range reg.Paths() {
		n += len(cfg.Rows(path))
	}
	fmt.Fprintf(out, "migrate: revision %d read at schema %d, %d rows\n", rev, schema.Version, n)
	// A row that was valid before and fails a check this version added is not read at boot, so the box
	// starts; every commit is then refused until the row is changed. Said here, with the
	// path and code, and the update goes on: the owner fixes the row on either version.
	checks := schema.ValidateRows(reg, cfg)
	checks = append(checks, schema.ValidateConfig(reg, cfg, cfg, "")...)
	for _, p := range schema.Errors(checks) {
		fmt.Fprintf(out, "migrate: warning: this version refuses every commit until this is changed: %s %s %s %s: %s\n", p.Code, p.Path, p.ID, p.Field, p.Message)
	}
	// The managed store too, as the first boot reads it (A-2936). A record this version can't read
	// is set aside there with an alarm, not a start that fails, so it is said here and doesn't stop
	// the update: an owner writes its state again.
	bad, err := commit.UnreadableManaged(reg, root)
	if err != nil {
		return fmt.Errorf("the managed store: %w", err)
	}
	for _, b := range bad {
		fmt.Fprintf(out, "migrate: warning: a managed record this version can't read will be set aside at the first boot: %s\n", b)
	}
	return nil
}

// nothingCommitted is a config root with no running revision yet: the first config is read at the
// first boot.
type nothingCommitted struct{ why string }

func (e *nothingCommitted) Error() string { return e.why }

// unreadable is a revision with problems this version can't read past.
type unreadable struct {
	rev      int
	problems []schema.Problem
}

func (e *unreadable) Error() string {
	return fmt.Sprintf("revision %d has %d problems this version can't read past: change them on the running version, and try again", e.rev, len(e.problems))
}

// registryFor is the registry the daemon would start with on root: the core's objects and those of the
// addons installed under it. The daemon's start reads the addon store before it builds its
// registry, so a config that holds an addon's rows is readable there; the update's checks must read it
// the same way. Nothing is written: a root with no addon store has none installed.
func registryFor(root string) (*schema.Registry, error) {
	dir := filepath.Join(root, "addon")
	if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
		return all.Registry()
	}
	h, err := host.Open(dir, nil, host.Datasets{}, time.Now)
	if err != nil {
		return nil, fmt.Errorf("the addon store: %w", err)
	}
	return registryOf(h)
}

// readRunning reads the running revision under root as this build would at its first boot: the same
// migrations, the same strict decoding, and the same refusal of a newer schema. Nothing is written.
func readRunning(root string) (*schema.Registry, *schema.Config, int, error) {
	reg, err := registryFor(root)
	if err != nil {
		return nil, nil, 0, err
	}
	dir := filepath.Join(root, "config", "commits")
	if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
		return reg, nil, 0, &nothingCommitted{fmt.Sprintf("no commits yet in %s, so the first config is read at the first boot", dir)}
	}
	l, err := store.OpenLog(dir)
	if err != nil {
		return reg, nil, 0, err
	}
	rev := l.Running()
	if rev == 0 {
		return reg, nil, 0, &nothingCommitted{"nothing committed yet"}
	}
	rec, err := l.Record(rev)
	if err != nil {
		return reg, nil, rev, fmt.Errorf("revision %d: %w", rev, err)
	}
	cfg, problems, err := schema.DecodeConfig(reg, rec.Snapshot)
	if err != nil {
		return reg, nil, rev, fmt.Errorf("revision %d: %w", rev, err)
	}
	var bad []schema.Problem
	for _, p := range problems {
		if p.Severity == schema.SevError {
			bad = append(bad, p)
		}
	}
	if len(bad) > 0 {
		return reg, nil, rev, &unreadable{rev: rev, problems: bad}
	}
	return reg, cfg, rev, nil
}
