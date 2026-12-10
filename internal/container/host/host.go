// Package host is the manager's Host on a real box: ZFS through the zfs command, the network through
// netattach, the bundle on tmpfs, the shim as a detached process of flintwall-ctr's own binary, and
// crun for kill, exec, update and delete. What's pure here (names, the generated files, the shim's
// record) is unit-tested; the rest is the lab's.
package host

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/container/lifecycle"
	"flintwall.org/flintwall/internal/container/logrelay"
	"flintwall.org/flintwall/internal/container/spec"
)

// Paths are where things live.
type Paths struct {
	Pool      string // /container/settings pool-dataset
	Component string // the mounted component: bin/crun, bin/flintwall-ctr, share/seccomp.json
	Run       string // /run/flintwall/ctr
	State     string // /var/lib/flintwall/container
	// CgroupParent is the containers' parent cgroup, with its leading slash; empty is flintwall-containers.
	CgroupParent string
}

// PassThrough makes a directory others may search but not list (0711). A container with its own
// ids runs as none of the host's users, and crun opens its rootfs, under the runtime directory
// and its bundle, as the container's root: on the lab a 0700 runtime directory refused every
// start ("open .../clone/rootfs: Permission denied").
func PassThrough(dir string) error {
	if err := os.MkdirAll(dir, 0o711); err != nil {
		return err
	}
	return os.Chmod(dir, 0o711)
}

// OOMExit says whether a container's end was the OOM killer's. Its own memory.events, read each
// second, sees a kill in a container that lived; one killed within the first second (on the lab, a
// 64 MiB hog) is gone with its cgroup before the shim reads it, and crun deletes the cgroup on its
// way out. Then a SIGKILL while the parent's oom_kill, which counts its children's and outlives
// them, went up is the OOM killer's.
func OOMExit(own, parentBefore, parentAfter int, signal string) bool {
	return own > 0 || (signal == "SIGKILL" && parentAfter > parentBefore)
}

// Datasets of one container and image.
func (p Paths) ImageDS(digest string) string {
	return p.Pool + "/image/" + strings.TrimPrefix(digest, "sha256:")
}
func (p Paths) RootDS(id string) string { return p.Pool + "/ct/" + id + "/root" }

// FetchDS is the dataset the fetch children write blobs into, each pull in a directory of its own
// owned by flintwall-ctr (M13-3). It's on the pool, as a layer can be gigabytes.
func (p Paths) FetchDS() string             { return p.Pool + "/fetch" }
func (p Paths) FetchDir() string            { return filepath.Join(p.State, "fetch") }
func (p Paths) VolDS(id, mid string) string { return p.Pool + "/ct/" + id + "/vol/" + mid }

// Dirs of one container.
func (p Paths) Bundle(id string) string { return filepath.Join(p.Run, id) }
func (p Paths) Rootfs(id string) string { return filepath.Join(p.CloneMount(id), "rootfs") }

// CloneMount is where a container's root clone is mounted: the image dataset's copy, whose rootfs
// directory is the container's root, so nothing else on the dataset is in the container's view.
func (p Paths) CloneMount(id string) string { return filepath.Join(p.Run, id, "clone") }
func (p Paths) VolDir(id, mid string) string {
	return filepath.Join(p.State, "vol", id, mid)
}
func (p Paths) ShimFile(id string) string   { return filepath.Join(p.Run, id, "shim.json") }
func (p Paths) RecentFile(id string) string { return filepath.Join(p.Run, id, "recent.json") }

// RecentReq is the file the manager makes to ask a running shim for its recent lines: the shim writes
// RecentFile and removes it. The lines were written every second a line came in, whole, on /run, charged to
// the manager's cgroup.
func (p Paths) RecentReq(id string) string { return filepath.Join(p.Run, id, "recent.req") }
func (p Paths) CrunRoot() string            { return filepath.Join(p.Run, "crun") }
func (p Paths) Crun() string                { return filepath.Join(p.Component, "bin", "crun") }

// ShimRecord is what a shim writes as it starts its container and as the container ends. The
// manager reads it on each tick, so a manager restart loses nothing.
type ShimRecord struct {
	ShimPID int            `json:"shim-pid"`
	Started time.Time      `json:"started,omitzero"`
	Exited  time.Time      `json:"exited,omitzero"`
	Exit    lifecycle.Exit `json:"exit"`
	Why     string         `json:"why,omitempty"`
	Dropped int64          `json:"log-dropped"`
	// ShimStart is the shim's start time in clock ticks since boot (field 22 of its stat), so a pid that
	// another process has since taken is not mistaken for the shim.
	ShimStart string `json:"shim-start,omitempty"`
	// Mark is what the container was started with.
	Mark *spec.StartMark `json:"mark,omitempty"`
}

// ShimEnded says whether a record that has a start and no exit belongs to a shim that is gone: its pid
// is not alive, or is alive as another process (start says what startOf, the process's start time as
// the kernel gives it, answers). A record from before ShimStart was kept is judged by the pid alone.
// startOf answers "" and no error for a process that is not there, and an error when it could not tell:
// a shim is never taken as gone for what could not be read.
func ShimEnded(r ShimRecord, startOf func(pid int) (string, error)) bool {
	if r.Started.IsZero() || !r.Exited.IsZero() {
		return false
	}
	got, err := startOf(r.ShimPID)
	if err != nil {
		return false
	}
	return got == "" || (r.ShimStart != "" && got != r.ShimStart)
}

// ShimGone is the record the manager writes for a shim that ended without writing its own exit: killed,
// or failed before it could report. The container is taken as ended with an error, and its runtime state
// is deleted with it, so nothing is left running that nothing watches.
func ShimGone(r ShimRecord, now time.Time, why string) ShimRecord {
	r.Exited, r.Exit, r.Why = now, lifecycle.Exit{Code: -1}, why
	return r
}

// ShimArgs are what the manager starts a shim with, as one JSON argument.
type ShimArgs struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Bundle   string `json:"bundle"`
	Crun     string `json:"crun"`
	CrunRoot string `json:"crun-root"`
	Record   string `json:"record"`
	Recent   string `json:"recent"`
	// RecentReq is the request file for Recent.
	RecentReq string `json:"recent-req,omitempty"`
	// LogConf is the file a changed log setting is left in for the running shim.
	LogConf string   `json:"log-conf,omitempty"`
	Log     spec.Log `json:"log"`
	// CgroupParent is the containers' parent cgroup, empty for the default.
	CgroupParent string          `json:"cgroup-parent,omitempty"`
	Mark         *spec.StartMark `json:"mark,omitempty"`
}

// ReadShim reads a shim's record.
func ReadShim(path string) (ShimRecord, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return ShimRecord{}, false
	}
	var r ShimRecord
	if json.Unmarshal(b, &r) != nil {
		return ShimRecord{}, false
	}
	return r, true
}

// WriteShim writes it atomically.
func WriteShim(path string, r ShimRecord) error {
	b, _ := json.Marshal(r)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ResolvConf is a container's /etc/resolv.conf: its dns, else the bridge's own addresses.
func ResolvConf(c spec.Container) []byte {
	var b strings.Builder
	b.WriteString("# Written by Flintwall for container " + c.Name + "\n")
	servers := c.DNS
	if len(servers) == 0 && c.Net != nil {
		if c.Net.Gateway4.IsValid() && c.Net.Address.IsValid() {
			servers = append(servers, c.Net.Gateway4.String())
		}
		if c.Net.Address6.IsValid() {
			for _, a := range c.Net.Bridge6 {
				servers = append(servers, a.String())
				break
			}
		}
	}
	for i, s := range servers {
		if i == 3 {
			break
		}
		b.WriteString("nameserver " + s + "\n")
	}
	if len(c.DNSSearch) > 0 {
		b.WriteString("search " + strings.Join(c.DNSSearch, " ") + "\n")
	}
	return []byte(b.String())
}

// Hosts is a container's /etc/hosts.
func Hosts(c spec.Container) []byte {
	var b strings.Builder
	b.WriteString("127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n")
	if c.Net != nil {
		if c.Net.Address.IsValid() {
			fmt.Fprintf(&b, "%s\t%s\n", c.Net.Address, c.Hostname)
		}
		if c.Net.Address6.IsValid() && !c.Net.Follows {
			fmt.Fprintf(&b, "%s\t%s\n", c.Net.Address6, c.Hostname)
		}
	}
	extra := append([]string(nil), c.ExtraHosts...)
	sort.Strings(extra)
	for _, e := range extra {
		n, a, _ := strings.Cut(e, "=")
		fmt.Fprintf(&b, "%s\t%s\n", a, n)
	}
	return []byte(b.String())
}

// Shift is a host id for a container id, under its own range or not.
func Shift(c spec.Container, id uint32) int {
	if c.Userns {
		return int(c.IDBase + id)
	}
	return int(id)
}

// ShiftID moves an id from the range that starts at from to the range that starts at to, both of
// ranges of UsernsSize ids, and says whether it moved. An id outside the old range is left as it is:
// one already in the new range (the file was moved before, by another name or an earlier walk), or
// one that was never in the container's range. Ranges are the manager's own, a whole multiple of the
// size apart or the same, so they never overlap part way.
func ShiftID(id uint32, from, to int64) (uint32, bool) {
	if from == to {
		return id, false
	}
	n := int64(id)
	if n < from || n >= from+UsernsSize {
		return id, false
	}
	return uint32(n - from + to), true
}

// IDBaseProp is the user property on a root clone or a volume dataset that records the first host id
// of the range its files are owned in: 0 for a container with no user namespace of its own.
const IDBaseProp = "flintwall:idbase"

// WantBase is the first host id of the range the container's files belong in.
func WantBase(c spec.Container) int64 {
	if c.Userns {
		return int64(c.IDBase)
	}
	return 0
}

// VolumeBasePlan says what a start does about a volume that records base `recorded` (the property's
// value as zfs prints it) when the container's range starts at want: the base to move the files from, and
// whether to move them. A volume with no record is taken to be where the container wants it. A record
// that is not a number is an error, not a guess.
func VolumeBasePlan(recorded string, want int64) (from int64, walk bool, err error) {
	r := strings.TrimSpace(recorded)
	if r == "" || r == "-" {
		return want, false, nil
	}
	n, err := strconv.ParseInt(r, 10, 64)
	if err != nil || n < 0 {
		return 0, false, fmt.Errorf("the volume records its id base as %q, which is not a number", r)
	}
	return n, n != want, nil
}

// UsernsSize is how many ids a container's range holds.
const UsernsSize = 65536

// LogFile is where the manager leaves a running container's new log settings for its shim to pick
// up (CT-LOG-LIVE-1): the shim looks at it each second and applies what it finds.
func (p Paths) LogFile(id string) string { return filepath.Join(p.Run, id, "log.json") }

// WriteLogConf writes new log settings for a running shim, by rename so it never reads half a file.
func WriteLogConf(path string, l spec.Log) error {
	b, err := json.Marshal(l)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ReadLogConf reads settings WriteLogConf left, with the file's modification time so a shim can tell
// a new one from one it has applied. It reports false for no file or one that doesn't parse.
func ReadLogConf(path string) (spec.Log, time.Time, bool) {
	st, err := os.Stat(path)
	if err != nil {
		return spec.Log{}, time.Time{}, false
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return spec.Log{}, time.Time{}, false
	}
	var l spec.Log
	if json.Unmarshal(b, &l) != nil {
		return spec.Log{}, time.Time{}, false
	}
	return l, st.ModTime(), true
}

// applyLogConf picks up new log settings the manager left for a shim, once each time the file
// changes. redial reconnects the system log, and is called only when the tag, facility or target
// changed; if it fails the file is tried again next second. The relay takes the rest.
func applyLogConf(path string, applied *spec.Log, at *time.Time, redial func(spec.Log) error, relay *logrelay.Relay) {
	l, mt, ok := ReadLogConf(path)
	if !ok || mt.Equal(*at) {
		return
	}
	if l != *applied {
		if l.Tag != applied.Tag || l.Facility != applied.Facility || l.Target != applied.Target {
			if err := redial(l); err != nil {
				return
			}
		}
		relay.Reconfigure(logrelay.Config{RateLimit: l.RateLimit, MaxLine: l.MaxLine, Buffer: l.Buffer, Target: l.Target})
		*applied = l
	}
	*at = mt
}

// leftByRestore is the mount a volume restore's scratch dataset names, "" for a name that is not one.
func leftByRestore(name string) string {
	if m, ok := strings.CutPrefix(name, "restore-"); ok {
		return m
	}
	m, _ := strings.CutPrefix(name, "replaced-")
	if m == name {
		return ""
	}
	return m
}

// OrphanDatasets are the datasets under a pool's ct that nothing holds, from the names zfs lists below
// pool/ct (as pool-relative paths, "<id>", "<id>/root", "<id>/vol", "<id>/vol/<mount>"): the root clone and
// the volumes of a container the manager does not know, and the volumes of one it knows that no mount row
// names, which a removed row with keep-on-remove left. held says, for each container the manager knows, the
// mounts its config has. Sorted, whole dataset names with the pool in front.
//
// running says which of those names a restore that is still running is receiving into (its mark names a live
// process): not left over, whether or not the volume is there. A restore-<mount> that no live restore holds is
// a leftover, beside a volume or not; a replaced-<mount> is one only beside the volume it was replaced by,
// since with none it is the volume's data, which the next start puts back.
func OrphanDatasets(pool string, names []string, held map[string]map[string]bool, running map[string]bool) []string {
	var out []string
	have := map[string]bool{}
	for _, n := range names {
		have[strings.Trim(n, "/")] = true
	}
	for _, n := range names {
		parts := strings.Split(strings.Trim(n, "/"), "/")
		id := parts[0]
		mounts, known := held[id]
		switch {
		case len(parts) == 2 && strings.HasPrefix(parts[1], "restore-") && !running[strings.Join(parts, "/")]:
			// What a restore that was cut leaves, beside its volume or not.
		case len(parts) == 2 && strings.HasPrefix(parts[1], "replaced-") && have[id+"/vol/"+leftByRestore(parts[1])]:
		case len(parts) == 2 && parts[1] == "root" && !known:
		case len(parts) == 3 && parts[1] == "vol" && (!known || !mounts[parts[2]]):
		default:
			continue
		}
		out = append(out, pool+"/ct/"+strings.Join(parts, "/"))
	}
	sort.Strings(out)
	return out
}
