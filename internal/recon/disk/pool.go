package disk

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/alarm"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/platform"
	"flintwall.org/flintwall/internal/tz"
)

// PoolOptions say where the pool's things are.
type PoolOptions struct {
	Pool       string // zroot
	FWPlatform string // fw-platform, which root runs for the actions that change disks
	Zfs        string
	ArcParam   string // /sys/module/zfs/parameters/zfs_arc_max
	ArcStats   string // /proc/spl/kstat/zfs/arcstats
	// ArcBoot is the file the next boot reads the cap from (fw-mounts), on the state dataset. Present when
	// arc-max is a number; absent for auto, which the image works out from the memory.
	ArcBoot string
	MemInfo string // /proc/meminfo
	// ScrubWaitsFor is how long a scheduled scrub waits for a long SMART test (a day).
	ScrubWaitsFor time.Duration
}

// PoolSettings are /system/disk's settings, resolved.
type PoolSettings struct {
	Scrub        string
	Trim         string // trim-schedule: none, or a schedule like Scrub
	SpaceWarn    int
	LogQuota     int64 // bytes, 0 auto
	MetricsQuota int64
	ArcMax       int64  // bytes, 0 auto
	Autotrim     string // yes, no, auto
	Failmode     string
	Autoexpand   bool
	AvoidScrub   bool
}

// PoolSub is /system/disk: the pool's settings applied, its status read, its actions, the scrub
// schedule and the space alarms.
type PoolSub struct {
	d *Subsystem
	o PoolOptions

	mu        sync.Mutex
	set       PoolSettings
	applied   bool
	busy      string // the action running
	lastScrub time.Time
	since     time.Time // the scrub scheduler's last look
	waitSince time.Time
	scrubDone map[string]time.Time // pool -> end of the last completed scrub, as zpool said
	trimSince time.Time            // the trim scheduler's last look
	trimFail  string               // why the last scheduled trim did not run, until one does
	trimFailT time.Time
	trimRan   time.Time // when the core last started a scheduled trim
	status    map[string]PoolDetail
	espLast   []ESPState
	espAt     time.Time
	espRead   bool
	espFlight *espFlight
	relMem    *reserveRecord // a release whose record could not be written
}

// NewPool returns the pool subsystem, which shares d's way of running zpool and its time limits.
func NewPool(d *Subsystem, o PoolOptions) *PoolSub {
	if o.Pool == "" {
		o.Pool = "zroot"
	}
	if o.Zfs == "" {
		o.Zfs = "/usr/sbin/zfs"
	}
	if o.ArcParam == "" {
		o.ArcParam = "/sys/module/zfs/parameters/zfs_arc_max"
	}
	if o.ArcStats == "" {
		o.ArcStats = "/proc/spl/kstat/zfs/arcstats"
	}
	if o.ArcBoot == "" {
		o.ArcBoot = "/var/lib/flintwall/arc-max"
	}
	if o.MemInfo == "" {
		o.MemInfo = "/proc/meminfo"
	}
	if o.ScrubWaitsFor <= 0 {
		o.ScrubWaitsFor = 24 * time.Hour
	}
	return &PoolSub{d: d, o: o, scrubDone: map[string]time.Time{}, status: map[string]PoolDetail{}}
}

// Name implements recon.Subsystem.
func (p *PoolSub) Name() string { return "pool" }

// DependsOn implements recon.Subsystem.
func (p *PoolSub) DependsOn() []string { return nil }

// Desired implements recon.Subsystem.
func (p *PoolSub) Desired(e *schema.Effective) (recon.State, error) {
	st := PoolSettings{Scrub: "first-sat 03:00", Trim: "none", SpaceWarn: 80, MetricsQuota: 512 << 20, Autotrim: "auto", Failmode: "continue", Autoexpand: true, AvoidScrub: true}
	if rows := e.Rows(platform.DiskPath); len(rows) > 0 {
		r := rows[0]
		st.Scrub, st.SpaceWarn = r.Get("scrub-schedule").Str(), int(r.Get("space-warn").Int())
		st.Trim = r.Get("trim-schedule").Str()
		if v := r.Get("log-quota"); !v.IsWord("auto") {
			st.LogQuota = v.Int()
		}
		st.MetricsQuota = r.Get("metrics-quota").Int()
		if v := r.Get("arc-max"); !v.IsWord("auto") {
			st.ArcMax = v.Int()
		}
		st.Autotrim, st.Failmode, st.Autoexpand = r.Get("autotrim").Str(), r.Get("failmode").Str(), r.Get("autoexpand").Bool()
	}
	if rows := e.Rows(platform.HealthPath); len(rows) > 0 {
		st.AvoidScrub = rows[0].Get("smart-avoid-scrub").Bool()
	}
	return st, nil
}

func (p *PoolSub) zfs(ctx context.Context, args ...string) ([]byte, error) {
	return p.d.run(ctx, "zfs", p.d.o.ZpoolTimeout, p.o.Zfs, args...)
}

// propsOf reads zpool get -Hp for some properties.
func (p *PoolSub) poolProps(ctx context.Context, props ...string) (map[string]string, error) {
	out, err := p.d.zpool(ctx, "get", "-Hp", "-o", "property,value", strings.Join(props, ","), p.o.Pool)
	if err != nil && len(out) == 0 {
		return nil, err
	}
	m := map[string]string{}
	for _, l := range strings.Split(string(out), "\n") {
		if f := strings.Fields(l); len(f) == 2 {
			m[f[0]] = f[1]
		}
	}
	return m, nil
}

func (p *PoolSub) logDataset() string     { return p.o.Pool + "/data/log" }
func (p *PoolSub) metricsDataset() string { return p.o.Pool + "/data/metrics" }

func (p *PoolSub) poolSize(ctx context.Context) int64 {
	m, err := p.poolProps(ctx, "size")
	if err != nil {
		return 0
	}
	n, _ := strconv.ParseInt(m["size"], 10, 64)
	return n
}

// AutoArc is arc-max's auto: a eighth of the memory, between 256 MiB and 1 GiB.
func AutoArc(ram int64) int64 {
	a := ram / 8
	if a < 256<<20 {
		a = 256 << 20
	}
	if a > 1<<30 {
		a = 1 << 30
	}
	return a
}

func (p *PoolSub) ram() int64 {
	b, err := os.ReadFile(p.o.MemInfo)
	if err != nil {
		return 0
	}
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) >= 2 && f[0] == "MemTotal:" {
			n, _ := strconv.ParseInt(f[1], 10, 64)
			return n << 10
		}
	}
	return 0
}

// allSSD says every disk read so far is a non-rotating one, and whether any was read at all.
func (p *PoolSub) allSSD() (ssd, known bool) {
	p.d.mu.Lock()
	defer p.d.mu.Unlock()
	if len(p.d.readings) == 0 {
		return false, false
	}
	for _, r := range p.d.readings {
		if r.Rotation > 0 {
			return false, true
		}
	}
	return true, true
}

// Resolved is the settings with the autos worked out: what the pool should have.
type Resolved struct {
	Autotrim, Failmode, Autoexpand string // on/off, wait/continue, on/off
	LogQuota, MetricsQuota, Arc    int64
	Skip                           []string // properties left alone because auto could not be decided
}

// resolve works out the autos. autotrim=auto is on for a pool of SSDs alone; with no drive read it
// cannot be decided and is left as it is, said in Skip.
func resolve(s PoolSettings, poolSize, ram int64, ssd, known bool) Resolved {
	r := Resolved{Failmode: s.Failmode, MetricsQuota: s.MetricsQuota}
	r.Autoexpand = map[bool]string{true: "on", false: "off"}[s.Autoexpand]
	switch s.Autotrim {
	case "yes":
		r.Autotrim = "on"
	case "no":
		r.Autotrim = "off"
	default:
		switch {
		case !known:
			r.Skip = append(r.Skip, "autotrim")
		case ssd:
			r.Autotrim = "on"
		default:
			r.Autotrim = "off"
		}
	}
	if r.LogQuota = s.LogQuota; r.LogQuota == 0 {
		r.LogQuota = poolSize / 20
	}
	if r.Arc = s.ArcMax; r.Arc == 0 {
		r.Arc = AutoArc(ram)
	}
	return r
}

type poolOp struct {
	Set   PoolSettings
	Want  Resolved
	Zpool map[string]string // property -> value to set
	Quota map[string]int64  // dataset -> quota
	Arc   int64
	// ArcBoot is the new content of the file the next boot reads, when it differs from what is there;
	// ArcBootSet says the file is to change, and an empty ArcBoot with it removes the file.
	ArcBoot    string
	ArcBootSet bool
}

// Actual implements recon.Subsystem: the settings as they were last applied, with the properties as the
// pool has them. A property the pool does not have as wanted makes the plan.
func (p *PoolSub) Actual(ctx context.Context) (recon.State, error) {
	p.mu.Lock()
	cur := p.set
	p.mu.Unlock()
	return cur, nil
}

// Plan implements recon.Subsystem. It reads the pool, so a property changed from outside is put right.
func (p *PoolSub) Plan(desired, actual recon.State) []recon.Op {
	d := desired.(PoolSettings)
	op, ok := p.diff(context.Background(), d)
	if !ok {
		if a, isSet := actual.(PoolSettings); isSet && a == d {
			return nil
		}
		return []recon.Op{{Kind: "update", Object: "pool", Detail: "the schedule and thresholds", Impact: schema.Live, Data: poolOp{Set: d}}}
	}
	if len(op.Zpool)+len(op.Quota) == 0 && op.Arc == 0 && !op.ArcBootSet {
		p.mu.Lock()
		same := p.applied && p.set == d
		p.mu.Unlock()
		if same {
			return nil
		}
		return []recon.Op{{Kind: "update", Object: "pool", Detail: "the schedule and thresholds", Impact: schema.Live, Data: op}}
	}
	var parts []string
	for k, v := range op.Zpool {
		parts = append(parts, k+"="+v)
	}
	for k, v := range op.Quota {
		parts = append(parts, fmt.Sprintf("quota %s=%d", strings.TrimPrefix(k, p.o.Pool+"/"), v))
	}
	if op.Arc != 0 {
		parts = append(parts, fmt.Sprintf("arc-max=%d", op.Arc))
	}
	if op.ArcBootSet {
		parts = append(parts, "arc-max for the next boot")
	}
	sort.Strings(parts)
	return []recon.Op{{Kind: "update", Object: "pool", Detail: strings.Join(parts, ", "), Impact: schema.Live, Data: op}}
}

// diff reads the pool and returns what differs from d. false means the pool could not be read.
func (p *PoolSub) diff(ctx context.Context, d PoolSettings) (poolOp, bool) {
	op := poolOp{Set: d, Zpool: map[string]string{}, Quota: map[string]int64{}}
	props, err := p.poolProps(ctx, "autotrim", "autoexpand", "failmode", "size")
	if err != nil {
		return op, false
	}
	size, _ := strconv.ParseInt(props["size"], 10, 64)
	ssd, known := p.allSSD()
	op.Want = resolve(d, size, p.ram(), ssd, known)
	if w := op.Want.Autotrim; w != "" && props["autotrim"] != w {
		op.Zpool["autotrim"] = w
	}
	if props["autoexpand"] != op.Want.Autoexpand {
		op.Zpool["autoexpand"] = op.Want.Autoexpand
	}
	if props["failmode"] != op.Want.Failmode {
		op.Zpool["failmode"] = op.Want.Failmode
	}
	out, err := p.zfs(ctx, "get", "-Hp", "-o", "name,value", "quota", p.logDataset(), p.metricsDataset())
	if err == nil || len(out) > 0 {
		for _, l := range strings.Split(string(out), "\n") {
			f := strings.Fields(l)
			if len(f) != 2 {
				continue
			}
			have, _ := strconv.ParseInt(f[1], 10, 64)
			want := op.Want.MetricsQuota
			if f[0] == p.logDataset() {
				want = op.Want.LogQuota
			}
			if f[0] == p.logDataset() || f[0] == p.metricsDataset() {
				if want > 0 && have != want {
					op.Quota[f[0]] = want
				}
			}
		}
	}
	if b, err := os.ReadFile(p.o.ArcParam); err == nil {
		if have, _ := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); have != op.Want.Arc {
			op.Arc = op.Want.Arc
		}
	}
	want := ""
	if d.ArcMax > 0 {
		want = strconv.FormatInt(op.Want.Arc, 10)
	}
	have := ""
	if b, err := os.ReadFile(p.o.ArcBoot); err == nil {
		have = strings.TrimSpace(string(b))
	}
	if have != want {
		op.ArcBoot, op.ArcBootSet = want, true
	}
	return op, true
}

// Check implements recon.Subsystem.
//
// A quota below what its dataset already uses is W-DISK-2, caught here before anything changes: ZFS
// would refuse the property, and the commit would fail half way.
func (p *PoolSub) Check(ctx context.Context, ops []recon.Op) error {
	var bad []string
	for _, op := range ops {
		o, ok := op.Data.(poolOp)
		if !ok {
			continue
		}
		for _, ds := range sortedQuotaKeys(o.Quota) {
			out, err := p.zfs(ctx, "list", "-Hp", "-o", "used", ds)
			if err != nil {
				continue // unreadable here is Apply's to report
			}
			used, perr := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
			if perr == nil && o.Quota[ds] < used {
				bad = append(bad, fmt.Sprintf("%s uses %d bytes and the quota would be %d", ds, used, o.Quota[ds]))
			}
		}
	}
	if len(bad) > 0 {
		return fmt.Errorf("W-DISK-2: a quota below what the dataset uses can't be set (%s): free the space or raise the quota", strings.Join(bad, "; "))
	}
	return nil
}

func sortedQuotaKeys(m map[string]int64) []string {
	k := make([]string, 0, len(m))
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}

// Apply implements recon.Subsystem.
func (p *PoolSub) Apply(ctx context.Context, ops []recon.Op) error {
	var errs []string
	for _, op := range ops {
		o := op.Data.(poolOp)
		for _, k := range sortedKeys(o.Zpool) {
			if out, err := p.d.zpool(ctx, "set", k+"="+o.Zpool[k], p.o.Pool); err != nil {
				errs = append(errs, fmt.Sprintf("zpool set %s=%s: %s", k, o.Zpool[k], lastLine(out, err)))
			}
		}
		for ds, q := range o.Quota {
			if out, err := p.zfs(ctx, "set", fmt.Sprintf("quota=%d", q), ds); err != nil {
				errs = append(errs, fmt.Sprintf("zfs set quota on %s: %s", ds, lastLine(out, err)))
			}
		}
		if o.Arc != 0 {
			if err := os.WriteFile(p.o.ArcParam, []byte(strconv.FormatInt(o.Arc, 10)), 0o644); err != nil {
				errs = append(errs, "arc-max: "+err.Error())
			}
		}
		if o.ArcBootSet {
			if err := p.writeArcBoot(o.ArcBoot); err != nil {
				errs = append(errs, "arc-max for the next boot: "+err.Error())
			}
		}
		if len(errs) == 0 {
			p.mu.Lock()
			p.set, p.applied = o.Set, true
			p.mu.Unlock()
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// writeArcBoot makes the file the next boot reads hold the cap, atomically, or removes it for auto.
func (p *PoolSub) writeArcBoot(v string) error {
	if v == "" {
		if err := os.Remove(p.o.ArcBoot); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	tmp := p.o.ArcBoot + ".new"
	if err := os.WriteFile(tmp, []byte(v+"\n"), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, p.o.ArcBoot)
}

func sortedKeys(m map[string]string) []string {
	k := make([]string, 0, len(m))
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}

// Verify implements recon.Subsystem: the pool has what was asked, read back.
func (p *PoolSub) Verify(ctx context.Context, desired recon.State) []recon.Drift {
	op, ok := p.diff(ctx, desired.(PoolSettings))
	if !ok {
		return []recon.Drift{{Object: "pool", Field: "settings", Want: "readable", Got: "zpool gave no answer"}}
	}
	var out []recon.Drift
	for _, k := range sortedKeys(op.Zpool) {
		out = append(out, recon.Drift{Object: "pool", Field: k, Want: op.Zpool[k], Got: "different"})
	}
	for ds, q := range op.Quota {
		out = append(out, recon.Drift{Object: ds, Field: "quota", Want: strconv.FormatInt(q, 10), Got: "different"})
	}
	if op.Arc != 0 {
		out = append(out, recon.Drift{Object: "pool", Field: "arc-max", Want: strconv.FormatInt(op.Arc, 10), Got: "different"})
	}
	return out
}

// --- reading the pool ---

// Dev is one device in the pool's layout.
type Dev struct {
	Name, Path, State, Serial, Trim string
	// TrimTime is when zpool last acted on this device's trim (unix seconds, 0 for never), TrimDone the bytes
	// it has trimmed, TrimErrors its failed trims, and TrimUnsupported says the device cannot trim at all.
	TrimTime, TrimDone, TrimErrors int64
	TrimUnsupported                bool
	// Guid is the number zpool gives the member, which names it when its path is another disk's now.
	Guid string
	// Type is zpool's vdev_type: "disk" for a leaf, even one that has gone and has no path left.
	Type                        string
	Read, Write, Checksum, Slow int64
	// Depth is how deep in the pool's tree the device is: 0 for the pool itself.
	Depth int
}

// Scan is the pool's scrub or resilver as zpool reports it.
type Scan struct {
	Function, State string
	Start, End      int64 // unix seconds
	Repaired        int64
	Errors          int64
	Examined, Total int64
}

// PoolDetail is one pool's status.
type PoolDetail struct {
	Name, State, Status, Action string
	DataErrors                  string
	Devices                     []Dev
	Scan                        Scan
}

func str(v any) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}

// ParseDetail reads zpool status -j --json-int -t -s -v for one pool.
func ParseDetail(data []byte, name string) (PoolDetail, error) {
	var doc struct {
		Pools map[string]map[string]any `json:"pools"`
	}
	if err := decodeNumbers(data, &doc); err != nil {
		return PoolDetail{}, fmt.Errorf("zpool status gave an answer that isn't pool data: %w", err)
	}
	m, ok := doc.Pools[name]
	if !ok {
		return PoolDetail{}, fmt.Errorf("zpool status has no pool %s", name)
	}
	d := PoolDetail{Name: name, State: str(m["state"]), Status: str(m["status"]), Action: str(m["action"])}
	if sc, ok := m["scan_stats"].(map[string]any); ok {
		d.Scan = Scan{Function: str(sc["function"]), State: str(sc["state"]), Start: num(sc["start_time"]), End: num(sc["end_time"]),
			Repaired: num(sc["processed"]), Errors: num(sc["errors"]), Examined: num(sc["examined"]), Total: num(sc["to_examine"])}
	}
	if n := num(m["error_count"]); n > 0 {
		d.DataErrors = fmt.Sprintf("%d permanent errors", n)
	}
	if e, ok := m["errors"]; ok {
		if list, ok := e.([]any); ok {
			var lines []string
			for _, x := range list {
				if s := str(x); s != "" && !strings.HasPrefix(s, "No known data errors") {
					lines = append(lines, s)
				}
			}
			if len(lines) > 0 {
				d.DataErrors = strings.Join(lines, "; ")
			}
		}
	}
	var walk func(v map[string]any, depth int)
	walk = func(v map[string]any, depth int) {
		names := make([]string, 0, len(v))
		for k := range v {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			c, ok := v[k].(map[string]any)
			if !ok {
				continue
			}
			d.Devices = append(d.Devices, Dev{Name: str(c["name"]), Path: str(c["path"]), Guid: str(c["guid"]), State: str(c["state"]), Type: str(c["vdev_type"]),
				Read: num(c["read_errors"]), Write: num(c["write_errors"]), Checksum: num(c["checksum_errors"]),
				Slow: num(c["slow_ios"]), Trim: trimState(c),
					TrimTime: num(c["trim_time"]), TrimDone: num(c["trimmed"]), TrimErrors: num(c["trim_errors"]), TrimUnsupported: str(c["trim_notsup"]) == "1", Depth: depth})
			if sub, ok := c["vdevs"].(map[string]any); ok {
				walk(sub, depth+1)
			}
		}
	}
	if v, ok := m["vdevs"].(map[string]any); ok {
		walk(v, 0)
	}
	return d, nil
}

func trimState(c map[string]any) string {
	if str(c["trim_notsup"]) == "1" {
		return "not supported"
	}
	return str(c["trim_state"])
}

func (p *PoolSub) detail(ctx context.Context) (PoolDetail, error) {
	out, err := p.d.zpool(ctx, "status", "-j", "--json-int", "-t", "-s", "-v", p.o.Pool)
	if err != nil && len(out) == 0 {
		return PoolDetail{}, fmt.Errorf("zpool status failed: %w", err)
	}
	return ParseDetail(out, p.o.Pool)
}

// --- the schedule ---

// ScrubDue is the scrub scheduler's rule: the schedule's next slot after the last look has come.
func ScrubDue(sched string, since, now time.Time, loc *time.Location) bool {
	n := platform.Next(sched, since.In(loc))
	return !n.IsZero() && !n.After(now)
}

// NextScrub is when the schedule runs next, or "" for none.
func NextScrub(sched string, now time.Time, loc *time.Location) string {
	if n := platform.Next(sched, now.In(loc)); !n.IsZero() {
		return n.Format(time.RFC3339)
	}
	return ""
}

// Tick is one look of the scheduler: it starts the scrub whose slot has come, unless one or a resilver
// runs, or a long SMART test does and the wait has not run out (A-1423), and the trim whose slot has come.
func (p *PoolSub) Tick(ctx context.Context) {
	p.checkReserve(ctx)
	now := p.d.o.Now()
	p.mu.Lock()
	set, applied := p.set, p.applied
	p.mu.Unlock()
	p.tickScrub(ctx, now, set, applied)
	p.tickTrim(ctx, now, set, applied)
}

func (p *PoolSub) tickScrub(ctx context.Context, now time.Time, set PoolSettings, applied bool) {
	p.mu.Lock()
	since := p.since
	p.mu.Unlock()
	if !applied || set.Scrub == "" || set.Scrub == "none" {
		return
	}
	if since.IsZero() {
		p.mu.Lock()
		p.since = now
		p.mu.Unlock()
		return
	}
	loc := tz.Local()
	if !ScrubDue(set.Scrub, since, now, loc) {
		return
	}
	det, err := p.detail(ctx)
	if err != nil {
		p.d.o.Log.Warn("a scheduled scrub could not start: the pool was not readable", "topic", "disk", "error", err)
		return // since stays: it is due again next look
	}
	if det.Scan.State == "SCANNING" {
		p.advance(now)
		return
	}
	if set.AvoidScrub && p.longTestRunning() {
		p.mu.Lock()
		if p.waitSince.IsZero() {
			p.waitSince = now
		}
		waited := now.Sub(p.waitSince)
		p.mu.Unlock()
		if waited < p.o.ScrubWaitsFor {
			p.d.o.Log.Info("a scrub waits while a long self-test runs", "topic", "disk")
			return
		}
		p.d.o.Log.Warn("a scrub waited a day for a long self-test and starts anyway", "topic", "disk")
	}
	if out, err := p.d.zpool(ctx, "scrub", p.o.Pool); err != nil {
		p.d.o.Log.Warn("the scheduled scrub did not start", "topic", "disk", "error", lastLine(out, err))
		return
	}
	p.d.o.Log.Info("a scheduled scrub started", "topic", "disk")
	p.advance(now)
}

// trimLeaf is a device that holds data: a disk, or a file standing in for one (a pool made of files, as the lab
// uses, shows vdev_type file).
func trimLeaf(d Dev) bool { return d.Type == "disk" || d.Type == "file" }

// TrimVerdict says what a scheduled trim does with the pool as zpool shows it: "run" to start one (a
// suspended trim is resumed by it), "running" when a trim is already going (it is left alone, and the slot is used), or "unsupported" when no disk of the
// pool can be trimmed, which is a failure to report and not a trim to try.
func TrimVerdict(devs []Dev) string {
	leaves, unsup := 0, 0
	for _, d := range devs {
		if !trimLeaf(d) {
			continue
		}
		leaves++
		switch {
		case d.TrimUnsupported:
			unsup++
		case d.Trim == "ACTIVE": // a SUSPENDED one (the trim action's stop) is not running: zpool trim resumes it (A-4053)
			return "running"
		}
	}
	if leaves > 0 && unsup == leaves {
		return "unsupported"
	}
	return "run"
}

// tickTrim starts the scheduled trim. A slot is used when the trim runs, when one already runs, and when the
// trim cannot run for a reason that is said (the alarm disk-trim-failed): a failure is tried again at the next
// slot and not every minute. A pool that cannot be read keeps the slot due.
func (p *PoolSub) tickTrim(ctx context.Context, now time.Time, set PoolSettings, applied bool) {
	if !applied || set.Trim == "" || set.Trim == "none" {
		p.mu.Lock()
		p.trimSince, p.trimFail = time.Time{}, "" // a schedule switched on later does not catch up on old slots
		p.mu.Unlock()
		return
	}
	p.mu.Lock()
	since := p.trimSince
	if since.IsZero() {
		p.trimSince = now
		p.mu.Unlock()
		return
	}
	p.mu.Unlock()
	if !ScrubDue(set.Trim, since, now, tz.Local()) {
		return
	}
	fail := func(why string) {
		p.mu.Lock()
		p.trimSince, p.trimFail, p.trimFailT = now, why, now
		p.mu.Unlock()
		p.d.o.Log.Warn("the scheduled trim did not run", "topic", "disk", "error", why)
	}
	det, err := p.detail(ctx)
	if err != nil {
		p.d.o.Log.Warn("a scheduled trim could not start: the pool was not readable", "topic", "disk", "error", err)
		return
	}
	switch TrimVerdict(det.Devices) {
	case "running":
		p.mu.Lock()
		p.trimSince = now
		p.mu.Unlock()
		p.d.o.Log.Info("a scheduled trim is not started: one is already running", "topic", "disk")
		return
	case "unsupported":
		fail("no disk of the pool supports trim")
		return
	}
	if out, err := p.d.zpool(ctx, "trim", p.o.Pool); err != nil {
		fail("zpool trim: " + lastLine(out, err))
		return
	}
	p.mu.Lock()
	p.trimSince, p.trimFail, p.trimRan = now, "", now
	p.mu.Unlock()
	p.d.o.Log.Info("a scheduled trim started", "topic", "disk")
}

func (p *PoolSub) advance(now time.Time) {
	p.mu.Lock()
	p.since, p.waitSince = now, time.Time{}
	p.mu.Unlock()
}

func (p *PoolSub) longTestRunning() bool {
	p.d.mu.Lock()
	defer p.d.mu.Unlock()
	for ser, r := range p.d.readings {
		if r.TestInProgress == "" {
			// A reading taken after the start shows none: that test is over.
			if at, ok := p.d.longStarted[ser]; ok && p.d.lastRead.After(at) {
				delete(p.d.longStarted, ser)
			}
			continue
		}
		low := strings.ToLower(r.TestInProgress)
		_, started := p.d.longStarted[ser]
		// An NVMe drive names the test; a SATA drive does not, so what the core started and what is
		// left stand in for the name.
		if strings.Contains(low, "long") || strings.Contains(low, "extended") || r.TestLong || started {
			return true
		}
	}
	return false
}

// Run looks at the schedule every minute.
func (p *PoolSub) Run(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			p.Tick(ctx)
		}
	}
}

// --- alarms ---

// Alerts implements recon.Alerter: space, quotas, scrub results and permanent errors. A pool that cannot
// be read raises nothing here: disk-zpool-unreadable (the health subsystem) says so, and these alarms
// are held.
func (p *PoolSub) Alerts(ctx context.Context, desired recon.State) []recon.Alert {
	d, _ := desired.(PoolSettings)
	hold := []string{"disk-reserve-released:", "disk-space:", "disk-quota:", "disk-scrub-overdue:", "disk-scrub-repaired:", "disk-trim-failed:", "disk-data-errors:", "disk-esp:"}
	det, err := p.detail(ctx)
	if err != nil {
		return []recon.Alert{{Kind: "disk-pool-status-unreadable", Severity: alarm.Warning, Detail: err.Error(), Hold: hold}}
	}
	p.mu.Lock()
	p.status[p.o.Pool] = det
	p.mu.Unlock()
	var out []recon.Alert
	if rel := p.reserveReleased(); rel != nil {
		out = append(out, recon.Alert{Kind: "disk-reserve-released:" + p.o.Pool, Severity: alarm.Critical,
			Detail: fmt.Sprintf("%s was so full at %s that its reserve of %s (%s) was released, so that data can be deleted and the box keeps logging people in. Delete data (logs, snapshots, old boot environments): the reserve is taken again when the pool is below %d%% in use",
				p.o.Pool, rel.At.UTC().Format(time.RFC3339), humanBytes(rel.Bytes), rel.Dataset, p.reserveWarn(d.SpaceWarn))})
	}
	if props, err := p.d.zpool(ctx, "list", "-Hp", "-o", "name,size,allocated", p.o.Pool); err == nil {
		if f := strings.Fields(string(props)); len(f) == 3 {
			size, _ := strconv.ParseInt(f[1], 10, 64)
			alloc, _ := strconv.ParseInt(f[2], 10, 64)
			if a, ok := SpaceAlert(p.o.Pool, size, alloc, d.SpaceWarn); ok {
				out = append(out, a)
			}
		}
	} else {
		out = append(out, recon.Alert{Kind: "disk-pool-status-unreadable", Severity: alarm.Warning, Detail: "zpool list: " + lastLine(props, err), Hold: hold})
	}
	if lines, err := p.zfs(ctx, "list", "-Hp", "-o", "name,used,quota", p.logDataset(), p.metricsDataset()); err == nil || len(lines) > 0 {
		for _, l := range strings.Split(string(lines), "\n") {
			f := strings.Fields(l)
			if len(f) != 3 {
				continue
			}
			used, _ := strconv.ParseInt(f[1], 10, 64)
			quota, _ := strconv.ParseInt(f[2], 10, 64)
			if a, ok := QuotaAlert(f[0], used, quota); ok {
				out = append(out, a)
			}
		}
	}
	if det.DataErrors != "" {
		out = append(out, recon.Alert{Kind: "disk-data-errors:" + p.o.Pool, Severity: alarm.Error, Detail: det.DataErrors})
	}
	if det.Scan.Function == "SCRUB" && det.Scan.State == "FINISHED" && (det.Scan.Repaired > 0 || det.Scan.Errors > 0) {
		out = append(out, recon.Alert{Kind: "disk-scrub-repaired:" + p.o.Pool, Severity: alarm.Warning,
			Detail: fmt.Sprintf("the last scrub repaired %d bytes and found %d errors", det.Scan.Repaired, det.Scan.Errors)})
	}
	if a, ok := ScrubOverdue(p.o.Pool, d.Scrub, det.Scan, p.d.o.Now()); ok {
		out = append(out, a)
	}
	p.mu.Lock()
	tf, tft, tr := p.trimFail, p.trimFailT, p.trimRan
	p.mu.Unlock()
	if a, ok := TrimOverdue(p.o.Pool, d.Trim, det.Devices, tr, p.d.o.Now()); ok && tf == "" {
		out = append(out, a)
	}
	if tf != "" {
		out = append(out, recon.Alert{Kind: "disk-trim-failed:" + p.o.Pool, Severity: alarm.Warning,
			Detail: fmt.Sprintf("the scheduled trim of %s did not run at %s: %s. It is tried again at the next slot of trim-schedule, and trim starts one now", p.o.Pool, tft.UTC().Format(time.RFC3339), tf)})
	}
	if p.o.FWPlatform != "" {
		if st, err := p.esp(ctx, false); err != nil {
			out = append(out, recon.Alert{Kind: "disk-pool-status-unreadable", Severity: alarm.Warning, Detail: "boot partitions: " + err.Error(), Hold: []string{"disk-esp:"}})
		} else {
			out = append(out, ESPAlerts(st)...)
		}
	}
	return out
}

// SpaceAlert is disk-space: a warning at warnPct, an error at 95.
func SpaceAlert(pool string, size, alloc int64, warnPct int) (recon.Alert, bool) {
	if size <= 0 {
		return recon.Alert{}, false
	}
	pct := int(alloc * 100 / size)
	switch {
	case pct >= 95:
		return recon.Alert{Kind: "disk-space:" + pool, Severity: alarm.Error, Detail: fmt.Sprintf("%d%% of the pool is in use; ZFS slows badly when nearly full", pct)}, true
	case warnPct > 0 && pct >= warnPct:
		return recon.Alert{Kind: "disk-space:" + pool, Severity: alarm.Warning, Detail: fmt.Sprintf("%d%% of the pool is in use, at or above space-warn %d", pct, warnPct)}, true
	}
	return recon.Alert{}, false
}

// QuotaAlert is disk-quota: a warning at 90% of the dataset's quota, an error at 98%.
func QuotaAlert(dataset string, used, quota int64) (recon.Alert, bool) {
	if quota <= 0 {
		return recon.Alert{}, false
	}
	pct := used * 100 / quota
	switch {
	case pct >= 98:
		return recon.Alert{Kind: "disk-quota:" + dataset, Severity: alarm.Error, Detail: fmt.Sprintf("%d%% of its quota is in use", pct)}, true
	case pct >= 90:
		return recon.Alert{Kind: "disk-quota:" + dataset, Severity: alarm.Warning, Detail: fmt.Sprintf("%d%% of its quota is in use", pct)}, true
	}
	return recon.Alert{}, false
}

// overdueLimit is twice a schedule's period, which a scrub or a trim older than is overdue; 0 for none.
func overdueLimit(sched string) time.Duration {
	switch {
	case sched == "" || sched == "none":
		return 0
	case strings.HasPrefix(sched, "daily"):
		return 2 * 24 * time.Hour
	case strings.HasPrefix(sched, "first-"):
		return 62 * 24 * time.Hour
	}
	return 14 * 24 * time.Hour
}

// TrimOverdue is disk-trim-failed for a trim that has not run for two periods of the schedule, however it
// came about: a slot that passed while the core was down is not caught up, a trim was suspended, or the
// core never saw the slot (A-4053). Measured from the newest trim any disk of the pool reports; a
// pool with none yet is not overdue until it could have been, as a scrub is not, and a trim that is running
// now is not overdue.
func TrimOverdue(pool, sched string, devs []Dev, ranAt, now time.Time) (recon.Alert, bool) {
	limit := overdueLimit(sched)
	if limit == 0 {
		return recon.Alert{}, false
	}
	var newest int64
	for _, d := range devs {
		if !trimLeaf(d) || d.TrimUnsupported {
			continue
		}
		if d.Trim == "ACTIVE" {
			return recon.Alert{}, false
		}
		newest = max(newest, d.TrimTime)
	}
	if !ranAt.IsZero() { // the core's own start of one counts, whatever zpool reports yet
		newest = max(newest, ranAt.Unix())
	}
	if newest == 0 {
		return recon.Alert{}, false
	}
	if age := now.Sub(time.Unix(newest, 0)); age > limit {
		return recon.Alert{Kind: "disk-trim-failed:" + pool, Severity: alarm.Warning, Detail: fmt.Sprintf("the last trim of %s was %d days ago; the schedule is %s. trim starts one now", pool, int(age.Hours()/24), sched)}, true
	}
	return recon.Alert{}, false
}

// ScrubOverdue is disk-scrub-overdue: no scrub completed within twice the schedule's period (62 days for
// a monthly one). A pool that has never been scrubbed is not overdue until it could have been.
func ScrubOverdue(pool, sched string, sc Scan, now time.Time) (recon.Alert, bool) {
	limit := overdueLimit(sched)
	if limit == 0 {
		return recon.Alert{}, false
	}
	if sc.Function != "SCRUB" || sc.State != "FINISHED" || sc.End == 0 {
		return recon.Alert{}, false // no completed scrub to measure from; the first slot starts one
	}
	if age := now.Sub(time.Unix(sc.End, 0)); age > limit {
		return recon.Alert{Kind: "disk-scrub-overdue:" + pool, Severity: alarm.Warning, Detail: fmt.Sprintf("the last scrub finished %d days ago; the schedule is %s", int(age.Hours()/24), sched)}, true
	}
	return recon.Alert{}, false
}

// The reserve (DISK-FULL-1). The image makes <pool>/reserved with a refreservation, 512 MiB, so there is
// room left to log in and delete data when the pool fills. ZFS keeps its slop space too, and writes stop
// before the pool reads 95% full on a small one, so a box that fills its pool can't log anyone in or
// start the core, and nothing gave the reserve back. At the error level (95% of the pool, or under 2% of
// it available to writers) the core releases the reservation, with a critical alarm saying what and why,
// and takes it again once use is below the warning level.

// reserveFile is where a release is kept, on the state dataset, so a restart knows to take it back.
const reserveFile = "reserve-released.json"

type reserveRecord struct {
	Dataset string    `json:"dataset"`
	Bytes   int64     `json:"bytes"`
	At      time.Time `json:"at"`
}

func (p *PoolSub) reserveDataset() string { return p.o.Pool + "/reserved" }

func (p *PoolSub) reserveReleased() *reserveRecord {
	data, err := os.ReadFile(filepath.Join(p.d.o.Dir, reserveFile))
	if err != nil {
		// The record could not be written when the pool had no room for it: the release is still known here.
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.relMem
	}
	var r reserveRecord
	if json.Unmarshal(data, &r) != nil || r.Dataset == "" || r.Bytes <= 0 {
		return nil
	}
	return &r
}

// reserveWarn is the use, in percent, below which a released reserve is taken again: the warning level.
func (p *PoolSub) reserveWarn(warn int) int {
	if warn <= 0 {
		return 80
	}
	return warn
}

// ReserveWanted is whether the pool is full enough to give the reserve back: 95% allocated, or under 2%
// of its size left for writers, which on a small pool comes first, as the reserve and ZFS's slop space
// are taken from what writers have.
func ReserveWanted(size, alloc, avail int64) bool {
	if size <= 0 {
		return false
	}
	return alloc*100/size >= 95 || avail*100 < size*2
}

func (p *PoolSub) checkReserve(ctx context.Context) {
	p.mu.Lock()
	warn := p.reserveWarn(p.set.SpaceWarn)
	p.mu.Unlock()
	props, err := p.d.zpool(ctx, "list", "-Hp", "-o", "name,size,allocated", p.o.Pool)
	if err != nil {
		return
	}
	f := strings.Fields(string(props))
	if len(f) != 3 {
		return
	}
	size, _ := strconv.ParseInt(f[1], 10, 64)
	alloc, _ := strconv.ParseInt(f[2], 10, 64)
	if size <= 0 {
		return
	}
	pct := int(alloc * 100 / size)
	rel := p.reserveReleased()
	if rel != nil {
		if pct >= warn {
			return
		}
		if out, err := p.zfs(ctx, "set", fmt.Sprintf("refreservation=%d", rel.Bytes), rel.Dataset); err != nil {
			p.d.o.Log.Warn("the pool's reserve could not be taken again", "topic", "disk", "dataset", rel.Dataset, "error", lastLine(out, err))
			return
		}
		os.Remove(filepath.Join(p.d.o.Dir, reserveFile))
		p.mu.Lock()
		p.relMem = nil
		p.mu.Unlock()
		p.d.o.Log.Info("the pool is below its warning level, and its reserve is taken again", "topic", "disk", "dataset", rel.Dataset, "bytes", rel.Bytes)
		return
	}
	avOut, err := p.zfs(ctx, "list", "-Hp", "-o", "avail", p.o.Pool)
	if err != nil {
		return
	}
	avail, err := strconv.ParseInt(strings.TrimSpace(string(avOut)), 10, 64)
	if err != nil || !ReserveWanted(size, alloc, avail) {
		return
	}
	out, err := p.zfs(ctx, "get", "-Hp", "-o", "value", "refreservation", p.reserveDataset())
	if err != nil {
		return // no reserve dataset: nothing to give back
	}
	have, _ := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	if have <= 0 {
		return
	}
	// Written before the release: a restart between the two must still know to take it back. A pool with no
	// room for a small file is the very case, so a record that can't be written does not stop the release: it
	// is held in memory, and said.
	rec := reserveRecord{Dataset: p.reserveDataset(), Bytes: have, At: p.d.o.Now()}
	data, _ := json.Marshal(rec)
	werr := os.MkdirAll(p.d.o.Dir, 0o700)
	if werr == nil {
		werr = os.WriteFile(filepath.Join(p.d.o.Dir, reserveFile), data, 0o600)
	}
	if out, err := p.zfs(ctx, "set", "refreservation=none", p.reserveDataset()); err != nil {
		os.Remove(filepath.Join(p.d.o.Dir, reserveFile))
		p.d.o.Log.Error("the pool's reserve could not be released", "topic", "disk", "dataset", p.reserveDataset(), "error", lastLine(out, err))
		return
	}
	if werr != nil {
		p.mu.Lock()
		p.relMem = &rec
		p.mu.Unlock()
		p.d.o.Log.Error("the pool's reserve was released but the note of its size could not be kept, so it is not taken again after a restart: set refreservation back by hand", "topic", "disk", "dataset", rec.Dataset, "bytes", have, "error", werr)
	}
	p.d.o.Log.Error("the pool is nearly full, so its reserve was released to let data be deleted", "topic", "disk", "pool", p.o.Pool, "percent", pct, "bytes", have)
}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%d MiB", n>>20)
	}
	return fmt.Sprintf("%d bytes", n)
}
