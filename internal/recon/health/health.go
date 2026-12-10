package health

import (
	"context"
	"fmt"
	"log/slog"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/alarm"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
)

// Settings are /system/health/settings and the sensor overrides.
type Settings struct {
	Interval   time.Duration
	MemoryWarn int // percent, 0 off
	ECC        bool
	Throttle   bool
	DriftAfter time.Duration // 0 never
	Overrides  map[string]Limits
}

// DriftItem is a difference the reconciler could not restore.
type DriftItem struct {
	Object string
	Owner  string
	Since  time.Time
}

// Options say where things are.
type Options struct {
	Tree Tree
	// KernelLog returns the kernel's recent log, for the process an OOM kill named.
	KernelLog func() string
	// Drift lists the differences standing now. Unset, drift-standing is never raised.
	Drift func(ctx context.Context) ([]DriftItem, error)
	Now   func() time.Time
	Log   *slog.Logger
}

// State is what one reading is compared with. It is the whole memory of the subsystem between reads.
type State struct {
	Known      map[string]bool
	ThrottleAt time.Time
	LastThrot  int64
	ThrotSet   bool
	// ThrotBy is each processor's last count: one that went offline and came back is compared with
	// what it had, not added to the sum as new.
	ThrotBy   map[string]int64
	CELast    map[string]int64
	CEAt      map[string]time.Time
	CEDetail  map[string]string
	LowCount  int
	OOMLast   int64
	OOMSet    bool
	OOMAt     time.Time
	OOMDetail string
	// GoneAt is when a sensor that read before was first found gone. One gone for goneForget is forgotten, so
	// the alarm for hardware taken out on purpose ends by itself.
	GoneAt map[string]time.Time
}

// goneForget is how long a sensor that is no longer there is reported before it is forgotten.
const goneForget = 24 * time.Hour

// NewState returns an empty state.
func NewState() State {
	return State{Known: map[string]bool{}, CELast: map[string]int64{}, CEAt: map[string]time.Time{}, CEDetail: map[string]string{}}
}

// oomRE matches both wordings of a kill: the whole box's ("Out of memory: Killed process") and one
// inside a control group that reached its memory limit ("Memory cgroup out of memory: Killed
// process"), which is how this image's zed, containers and addons are killed by design.
var oomRE = regexp.MustCompile(`((?:Memory cgroup )?)[Oo]ut of memory: Killed process ([0-9]+) \(([^)]*)\)`)

// OOMProcess is the process named by the last OOM line in the kernel's log, and says when it was a
// control group's limit that killed it.
func OOMProcess(log string) string {
	all := oomRE.FindAllStringSubmatch(log, -1)
	if len(all) == 0 {
		return ""
	}
	l := all[len(all)-1]
	if l[1] != "" {
		return fmt.Sprintf("%s (pid %s), killed at its control group's memory limit", l[3], l[2])
	}
	return fmt.Sprintf("%s (pid %s)", l[3], l[2])
}

// Evaluate compares one reading with the last and returns the alarms that stand now. It is pure: the
// subsystem feeds it what it read, and a test feeds it fixtures.
func Evaluate(st *State, set Settings, sensors []Sensor, cnt Counters, drift []DriftItem, oomProc string, now time.Time) []recon.Alert {
	var out []recon.Alert
	var holds []string
	seen := map[string]bool{}
	for _, s := range sensors {
		seen[s.ID] = true
		ov, has := set.Overrides[s.ID]
		// A sensor the operator has said to ignore raises nothing, however it reads or whether it reads at all: an
		// alarm it had clears at this pass. The list of sensors still shows it, as ignored, with the reason (A-4682).
		if has && ov.Ignore {
			st.Known[s.ID] = true
			if s.Ambiguous {
				out = append(out, recon.Alert{Kind: "health-sensor-ambiguous:" + s.ID, Severity: alarm.Warning, Detail: fmt.Sprintf("%s is ignored, but its name is shared with another sensor and follows the order the kernel found them in, so after a reboot the ignore may apply to the other one", s.ID)})
			}
			continue
		}
		if s.Err != "" {
			out = append(out, unreadable(s.ID, s.Err))
			holds = append(holds, "temperature:"+s.ID, "sensor-alarm:"+s.ID, "fan-stopped:"+s.ID)
			continue
		}
		j := Judge(s, ov, has)
		st.Known[s.ID] = true
		if has && s.Ambiguous {
			out = append(out, recon.Alert{Kind: "health-sensor-ambiguous:" + s.ID, Severity: alarm.Warning, Detail: fmt.Sprintf("%s has an override, but its name is shared with another sensor and follows the order the kernel found them in, so after a reboot the override may apply to the other one", s.ID)})
		}
		if s.Alarm {
			out = append(out, recon.Alert{Kind: "sensor-alarm:" + s.ID, Severity: alarm.Warning, Detail: fmt.Sprintf("%s reports its own alarm at %s", s.ID, reading(s))})
		}
		if s.Type == "fan" && s.HasMin && s.Min > 0 && s.Value == 0 {
			out = append(out, recon.Alert{Kind: "fan-stopped:" + s.ID, Severity: alarm.Error, Detail: fmt.Sprintf("%s reads 0 RPM, and its minimum is %.0f", s.ID, s.Min)})
		}
		if (s.Type == "temp" || s.Type == "thermal-zone") && j.Judged {
			switch {
			case j.HasCrit && s.Value >= j.Crit:
				out = append(out, recon.Alert{Kind: "temperature:" + s.ID, Severity: alarm.Error, Detail: fmt.Sprintf("%s is %.0f C, at or above the critical limit %.0f C (%s)", s.ID, s.Value, j.Crit, j.CritFrom)})
			case j.HasWarn && s.Value >= j.Warn:
				out = append(out, recon.Alert{Kind: "temperature:" + s.ID, Severity: alarm.Warning, Detail: fmt.Sprintf("%s is %.0f C, at or above %.0f C (%s)", s.ID, s.Value, j.Warn, j.WarnFrom)})
			}
		}
	}
	// A sensor that read before and is gone has lost its driver: its alarms are held, and it is said.
	var gone []string
	if st.GoneAt == nil {
		st.GoneAt = map[string]time.Time{}
	}
	for id := range st.Known {
		if seen[id] {
			delete(st.GoneAt, id)
			continue
		}
		at, ok := st.GoneAt[id]
		if !ok {
			st.GoneAt[id] = now
		} else if now.Sub(at) >= goneForget {
			delete(st.Known, id)
			delete(st.GoneAt, id)
			continue
		}
		gone = append(gone, id)
	}
	sort.Strings(gone)
	for _, id := range gone {
		if ov, has := set.Overrides[id]; has && ov.Ignore {
			continue
		}
		out = append(out, unreadable(id, "it is no longer there"))
		holds = append(holds, "temperature:"+id, "sensor-alarm:"+id, "fan-stopped:"+id)
	}

	if set.Throttle && cnt.ThrottleSeen {
		rose := false
		if cnt.ThrottleBy != nil {
			if st.ThrotBy == nil {
				st.ThrotBy = map[string]int64{}
			}
			for k, n := range cnt.ThrottleBy {
				if last, ok := st.ThrotBy[k]; ok && n > last {
					rose = true
				}
				st.ThrotBy[k] = n
			}
		} else {
			rose = cnt.Throttle > st.LastThrot
		}
		if st.ThrotSet && rose {
			st.ThrottleAt = now
		}
		st.LastThrot, st.ThrotSet = cnt.Throttle, true
		if !st.ThrottleAt.IsZero() && now.Sub(st.ThrottleAt) < time.Hour {
			out = append(out, recon.Alert{Kind: "cpu-throttled", Severity: alarm.Warning, Detail: fmt.Sprintf("the processor slowed itself down to stay cool %d times since boot, the last at %s", cnt.Throttle, st.ThrottleAt.UTC().Format(time.RFC3339))})
		}
	}

	if set.ECC {
		mcs := make([]string, 0, len(cnt.CE))
		for mc := range cnt.CE {
			mcs = append(mcs, mc)
		}
		sort.Strings(mcs)
		for _, mc := range mcs {
			n := cnt.CE[mc]
			if last, ok := st.CELast[mc]; ok && n > last {
				st.CEAt[mc] = now
				st.CEDetail[mc] = fmt.Sprintf("%s has corrected %d memory errors since boot, %d new", mc, n, n-last)
			}
			st.CELast[mc] = n
			if at := st.CEAt[mc]; !at.IsZero() && now.Sub(at) < 24*time.Hour {
				out = append(out, recon.Alert{Kind: "ecc-corrected:" + mc, Severity: alarm.Warning, Detail: st.CEDetail[mc]})
			}
		}
		for mc, n := range cnt.UE {
			if n > 0 {
				out = append(out, recon.Alert{Kind: "ecc-uncorrected:" + mc, Severity: alarm.Critical, Detail: fmt.Sprintf("%s has found %d memory errors it could not correct since boot", mc, n)})
			}
		}
	}

	if set.MemoryWarn > 0 && cnt.MemInfoSeen && cnt.MemTotal > 0 {
		if cnt.MemAvail*100/cnt.MemTotal < int64(set.MemoryWarn) {
			st.LowCount++
		} else {
			st.LowCount = 0
		}
		if st.LowCount >= 3 {
			out = append(out, recon.Alert{Kind: "memory-low", Severity: alarm.Warning, Detail: fmt.Sprintf("%d%% of memory is available, below memory-warn %d%%", cnt.MemAvail*100/cnt.MemTotal, set.MemoryWarn)})
		}
	}

	if cnt.OOMKillSeen {
		if st.OOMSet && cnt.OOMKill > st.OOMLast {
			st.OOMAt = now
			who := oomProc
			if who == "" {
				who = "a process the log no longer names"
			}
			st.OOMDetail = fmt.Sprintf("the kernel killed %s for memory, %d times since boot", who, cnt.OOMKill)
		}
		st.OOMLast, st.OOMSet = cnt.OOMKill, true
		if !st.OOMAt.IsZero() && now.Sub(st.OOMAt) < time.Hour {
			out = append(out, recon.Alert{Kind: "oom-kill", Severity: alarm.Error, Detail: st.OOMDetail})
		}
	}

	if set.DriftAfter > 0 {
		for _, d := range drift {
			if d.Owner == "external" || d.Since.IsZero() || now.Sub(d.Since) < set.DriftAfter {
				continue
			}
			out = append(out, recon.Alert{Kind: "drift-standing", Severity: alarm.Warning, Detail: fmt.Sprintf("%s has differed from the configuration for %s and the box cannot put it right", d.Object, now.Sub(d.Since).Round(time.Minute))})
			break // one alarm: the detail names the first, /system/drift lists the rest
		}
	}

	// The alarms of a sensor that could not be read are kept.
	if len(holds) > 0 {
		for i := range out {
			if strings.HasPrefix(out[i].Kind, "health-sensor-unreadable:") {
				out[i].Hold = holds
			}
		}
	}
	return out
}

func unreadable(id, why string) recon.Alert {
	return recon.Alert{Kind: "health-sensor-unreadable:" + id, Severity: alarm.Warning, Detail: fmt.Sprintf("%s could not be read: %s", id, why)}
}

func reading(s Sensor) string {
	if s.Unit == "" {
		return "its flag"
	}
	return strconv.FormatFloat(s.Value, 'f', -1, 64) + " " + s.Unit
}

// Subsystem is /system/health's watcher.
type Subsystem struct {
	o Options

	mu      sync.Mutex
	set     Settings
	applied bool
	st      State
	alerts  []recon.Alert
	sensors []Judged
	readAt  time.Time
	wake    chan struct{}
}

// New returns the subsystem.
func New(o Options) *Subsystem {
	if o.Tree.Hwmon == "" {
		o.Tree = DefaultTree()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.KernelLog == nil {
		o.KernelLog = readKernelLog
	}
	return &Subsystem{o: o, st: NewState(), wake: make(chan struct{}, 1)}
}

// Name implements recon.Subsystem.
func (s *Subsystem) Name() string { return "health" }

// DependsOn implements recon.Subsystem.
func (s *Subsystem) DependsOn() []string { return nil }

// ParseLimit reads a sensor override's number.
func ParseLimit(v string) (float64, bool) {
	if v == "" {
		return 0, false
	}
	f, err := strconv.ParseFloat(v, 64)
	return f, err == nil
}

// Desired implements recon.Subsystem.
func (s *Subsystem) Desired(e *schema.Effective) (recon.State, error) {
	st := Settings{Interval: 30 * time.Second, MemoryWarn: 10, ECC: true, Throttle: true, DriftAfter: 10 * time.Minute, Overrides: map[string]Limits{}}
	if rows := e.Rows(system.HealthSettingsPath); len(rows) > 0 {
		r := rows[0]
		st.Interval, _ = schema.ParseDuration(r.Get("sensor-interval").Str())
		st.MemoryWarn = 0
		if v := r.Get("memory-warn"); !v.IsWord("none") {
			st.MemoryWarn = int(v.Int())
		}
		st.ECC, st.Throttle = r.Get("ecc").Bool(), r.Get("throttle").Bool()
		st.DriftAfter = 0
		if v := r.Get("drift-alarm-after"); !v.IsWord("none") {
			st.DriftAfter, _ = schema.ParseDuration(v.Str())
		}
	}
	for _, r := range e.Rows(system.HealthSensorPath) {
		l := Limits{Ignore: r.Get("ignore").Bool(), Comment: r.Get("comment").Str()}
		l.Warn, l.HasWarn = ParseLimit(r.Get("warn").Str())
		l.Crit, l.HasCrit = ParseLimit(r.Get("crit").Str())
		st.Overrides[r.Get("sensor").Str()] = l
	}
	return st, nil
}

// ErrLimits is E-HEALTH-2: a warning limit that is not below the critical one.
func errLimits(id string, w, c float64) error {
	return &schema.Problem{Severity: schema.SevError, Code: "E-HEALTH-2", Path: system.HealthSensorPath, ID: id, Field: "warn", Rule: "warn-below-crit",
		Message: fmt.Sprintf("warn %v is not below crit %v", w, c)}
}

// Check implements recon.Subsystem: E-HEALTH-2.
func (s *Subsystem) Check(_ context.Context, ops []recon.Op) error {
	for _, op := range ops {
		set := op.Data.(Settings)
		ids := make([]string, 0, len(set.Overrides))
		for id := range set.Overrides {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			if l := set.Overrides[id]; l.HasWarn && l.HasCrit && l.Warn >= l.Crit {
				return errLimits(id, l.Warn, l.Crit)
			}
		}
	}
	return nil
}

// Actual implements recon.Subsystem.
func (s *Subsystem) Actual(context.Context) (recon.State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.applied {
		return nil, nil
	}
	return s.set, nil
}

func sameSettings(a, b Settings) bool {
	if a.Interval != b.Interval || a.MemoryWarn != b.MemoryWarn || a.ECC != b.ECC || a.Throttle != b.Throttle || a.DriftAfter != b.DriftAfter || len(a.Overrides) != len(b.Overrides) {
		return false
	}
	for k, v := range a.Overrides {
		if w, ok := b.Overrides[k]; !ok || w != v {
			return false
		}
	}
	return true
}

// Plan implements recon.Subsystem.
func (s *Subsystem) Plan(desired, actual recon.State) []recon.Op {
	d := desired.(Settings)
	if a, ok := actual.(Settings); ok && sameSettings(a, d) {
		return nil
	}
	return []recon.Op{{Kind: "update", Object: "health", Detail: "sensor limits and thresholds", Impact: schema.Live, Data: d}}
}

// Apply implements recon.Subsystem.
func (s *Subsystem) Apply(_ context.Context, ops []recon.Op) error {
	for _, op := range ops {
		s.mu.Lock()
		s.set, s.applied = op.Data.(Settings), true
		s.mu.Unlock()
	}
	s.Wake()
	return nil
}

// Verify implements recon.Subsystem.
func (s *Subsystem) Verify(_ context.Context, desired recon.State) []recon.Drift {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !sameSettings(s.set, desired.(Settings)) {
		return []recon.Drift{{Object: "health", Field: "settings", Want: "as committed", Got: "different"}}
	}
	return nil
}

// Wake asks for a reading now.
func (s *Subsystem) Wake() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// ReadNow reads everything once and keeps the alarms and the list.
func (s *Subsystem) ReadNow(ctx context.Context) {
	s.mu.Lock()
	set := s.set
	s.mu.Unlock()
	now := s.o.Now()
	sensors := append(s.o.Tree.ReadHwmon(), s.o.Tree.ReadThermal()...)
	cnt := s.o.Tree.ReadCounters()
	var drift []DriftItem
	if s.o.Drift != nil && set.DriftAfter > 0 {
		if d, err := s.o.Drift(ctx); err == nil {
			drift = d
		}
	}
	proc := ""
	s.mu.Lock()
	rising := cnt.OOMKillSeen && s.st.OOMSet && cnt.OOMKill > s.st.OOMLast
	s.mu.Unlock()
	if rising {
		proc = OOMProcess(s.o.KernelLog())
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.alerts = Evaluate(&s.st, set, sensors, cnt, drift, proc, now)
	s.sensors = s.sensors[:0]
	for _, x := range sensors {
		ov, has := set.Overrides[x.ID]
		s.sensors = append(s.sensors, Judge(x, ov, has))
	}
	s.readAt = now
}

// Alerts implements recon.Alerter: the alarms of the last reading.
func (s *Subsystem) Alerts(context.Context, recon.State) []recon.Alert {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]recon.Alert(nil), s.alerts...)
}

// Run reads at the interval, and asks for a pass when the alarms changed.
func (s *Subsystem) Run(ctx context.Context, trigger func(cause string)) {
	last := ""
	for {
		s.ReadNow(ctx)
		s.mu.Lock()
		var kinds []string
		for _, a := range s.alerts {
			kinds = append(kinds, a.Kind+"="+a.Severity)
		}
		iv := s.set.Interval
		s.mu.Unlock()
		if sig := strings.Join(kinds, ","); sig != last && trigger != nil {
			last = sig
			trigger("health")
		}
		if iv <= 0 {
			iv = 30 * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
		case <-time.After(iv):
		}
	}
}

// ViewPaths implements the view interface.
func (s *Subsystem) ViewPaths() []string { return []string{system.HealthSensorReadingPath} }

func limitText(has bool, v float64, from string) string {
	if !has {
		return "none"
	}
	return strconv.FormatFloat(v, 'f', -1, 64) + " (" + from + ")"
}

// View implements the view interface: every sensor as last read.
func (s *Subsystem) View(_ context.Context, _ string, _ map[string]string) ([]map[string]any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows := []map[string]any{}
	for _, j := range s.sensors {
		val := strconv.FormatFloat(j.Value, 'f', -1, 64)
		if j.Err != "" {
			val = "unreadable: " + j.Err
		}
		if j.NoProbe {
			val = ""
		}
		rows = append(rows, map[string]any{"sensor": j.ID, "type": j.Type, "label": j.Label, "value": val, "unit": j.Unit,
			"ignored": j.Ignored, "ignore-comment": j.IgnoreComment, "no-probe": j.NoProbe,
			"warn": limitText(j.HasWarn, j.Warn, j.WarnFrom), "crit": limitText(j.HasCrit, j.Crit, j.CritFrom), "alarm": j.Alarm, "judged": j.Judged,
			"reading-time": s.readAt.UTC().Format(time.RFC3339)})
	}
	return rows, nil
}
