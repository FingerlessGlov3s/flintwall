package host

import (
	"bytes"
	"fmt"
	"os/exec"
	"sort"
	"strings"
)

// ZFSCmd is ZFS through the zfs command, as the box has it.
type ZFSCmd struct{ Bin string }

func (z ZFSCmd) run(args ...string) (string, error) {
	bin := z.Bin
	if bin == "" {
		bin = "zfs"
	}
	var out, errb bytes.Buffer
	cmd := exec.Command(bin, args...)
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("zfs %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(errb.String()))
	}
	return strings.TrimSpace(out.String()), nil
}

// Create implements ZFS, making parents as needed.
func (z ZFSCmd) Create(ds string, props map[string]string) error {
	args := []string{"create", "-p"}
	keys := make([]string, 0, len(props))
	for k := range props {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		args = append(args, "-o", k+"="+props[k])
	}
	_, err := z.run(append(args, ds)...)
	return err
}

// Snapshot implements ZFS.
func (z ZFSCmd) Snapshot(ds, name string) error { _, err := z.run("snapshot", ds+"@"+name); return err }

// Rollback implements ZFS, destroying later snapshots as rollback must.
func (z ZFSCmd) Rollback(ds, name string) error { _, err := z.run("rollback", "-r", ds+"@"+name); return err }

// DestroySnapshot implements ZFS. A snapshot that isn't there is no error.
func (z ZFSCmd) DestroySnapshot(ds, name string) error {
	if !z.HasSnapshot(ds, name) {
		return nil
	}
	_, err := z.run("destroy", ds+"@"+name)
	return err
}

// Destroy implements ZFS.
func (z ZFSCmd) Destroy(ds string) error { _, err := z.run("destroy", "-r", ds); return err }

// Set implements ZFS.
func (z ZFSCmd) Set(ds, prop, value string) error { _, err := z.run("set", prop+"="+value, ds); return err }

// Exists implements ZFS.
func (z ZFSCmd) Exists(ds string) bool { _, err := z.run("list", "-H", "-o", "name", ds); return err == nil }

// HasSnapshot implements ZFS.
func (z ZFSCmd) HasSnapshot(ds, name string) bool {
	_, err := z.run("list", "-H", "-t", "snapshot", "-o", "name", ds+"@"+name)
	return err == nil
}

// Mountpoint implements ZFS.
func (z ZFSCmd) Mountpoint(ds string) string {
	m, err := z.run("get", "-H", "-o", "value", "mountpoint", ds)
	if err != nil || !strings.HasPrefix(m, "/") {
		return "/" + ds
	}
	return m
}
