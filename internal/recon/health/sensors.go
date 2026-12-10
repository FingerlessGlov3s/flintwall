// Package health watches the box's own hardware and memory: hwmon sensors, thermal zones, the
// processor's throttle counts, ECC error counts, memory pressure and OOM kills, and a difference the
// reconciler cannot put right (A-1502). It reads sysfs and procfs, so every path is an option and the
// tests run it against a fake tree.
package health

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Sensor is one thing read from hwmon or a thermal zone.
type Sensor struct {
	ID    string // name/device/input, or thermal/<type>
	Type  string // temp, fan, in, power, curr, intrusion, thermal-zone
	Label string
	Value float64
	Unit  string
	// Limits in the sensor's unit; HasWarn and HasCrit say whether the driver or a trip point gave one.
	DriverWarn, DriverCrit float64
	HasWarn, HasCrit       bool
	WarnFrom, CritFrom     string // driver or trip point
	Alarm                  bool   // the driver's own *_alarm or *_fault
	Min                    float64
	HasMin                 bool
	Err                    string // set when the reading could not be made
	// Ambiguous says the id carries an ordinal, or shares its name with another sensor's: which sensor
	// holds it can change when the kernel probes its devices in another order.
	Ambiguous bool
	base      string // the id before an ordinal was added
}

// Tree says where the kernel's files are.
type Tree struct {
	Hwmon, Thermal, Edac, CPU, MemInfo, VmStat string
	// Readlink resolves a link. Tests replace it, as a fixture on some systems cannot hold links.
	Readlink func(string) (string, error)
}

// DefaultTree is the real sysfs and procfs.
func DefaultTree() Tree {
	return Tree{Hwmon: "/sys/class/hwmon", Thermal: "/sys/class/thermal", Edac: "/sys/devices/system/edac/mc", CPU: "/sys/devices/system/cpu",
		MemInfo: "/proc/meminfo", VmStat: "/proc/vmstat", Readlink: os.Readlink}
}

func readStr(p string) (string, bool) {
	b, err := os.ReadFile(p)
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(b)), true
}

// readInt reads a number from a file. A file that is not there is (0, false, nil); one that is there
// and can't be read (EIO, ENODATA and EAGAIN are what a sleeping drive, a chip that has gone or a NIC
// with no firmware answer with) is an error, so a failed reading is not taken for a 0.
func readInt(p string) (int64, bool, error) {
	b, rerr := os.ReadFile(p)
	if rerr != nil {
		if errors.Is(rerr, fs.ErrNotExist) {
			return 0, false, nil
		}
		var pe *fs.PathError
		if errors.As(rerr, &pe) {
			rerr = pe.Err
		}
		return 0, false, fmt.Errorf("%s: could not be read: %v", filepath.Base(p), rerr)
	}
	s := strings.TrimSpace(string(b))
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, true, fmt.Errorf("%s: %q is not a number", filepath.Base(p), s)
	}
	return n, true, nil
}

var inputRE = regexp.MustCompile(`^(temp|fan|in|power|curr)([0-9]+)_input$`)
var intrusionRE = regexp.MustCompile(`^intrusion([0-9]+)_alarm$`)

var units = map[string]struct {
	unit string
	div  float64
}{"temp": {"C", 1000}, "fan": {"RPM", 1}, "in": {"V", 1000}, "power": {"W", 1e6}, "curr": {"A", 1000}}

// ReadHwmon reads every hwmon device. A reading that fails is a sensor with Err set, so the caller can
// say it could not be read, and not that it was absent.
func (t Tree) ReadHwmon() []Sensor {
	devs, _ := filepath.Glob(filepath.Join(t.Hwmon, "hwmon*"))
	sort.Strings(devs)
	var out []Sensor
	used := map[string]int{}
	for _, d := range devs {
		name, _ := readStr(filepath.Join(d, "name"))
		if name == "" {
			name = filepath.Base(d)
		}
		dev := "virtual"
		if t.Readlink != nil {
			if l, err := t.Readlink(filepath.Join(d, "device")); err == nil {
				dev = filepath.Base(filepath.ToSlash(l))
			}
		}
		entries, _ := os.ReadDir(d)
		var files []string
		for _, e := range entries {
			files = append(files, e.Name())
		}
		sort.Strings(files)
		for _, f := range files {
			if m := intrusionRE.FindStringSubmatch(f); m != nil {
				v, ok, err := readInt(filepath.Join(d, f))
				s := Sensor{ID: name + "/" + dev + "/intrusion" + m[1], Type: "intrusion", Label: "intrusion" + m[1], Alarm: v == 1}
				if err != nil {
					s.Err = err.Error()
				} else if !ok {
					s.Err = f + ": it is no longer there"
				}
				out = append(out, t.unique(used, s))
				continue
			}
			m := inputRE.FindStringSubmatch(f)
			if m == nil {
				continue
			}
			typ, n := m[1], m[2]
			prefix := filepath.Join(d, typ+n)
			label, ok := readStr(prefix + "_label")
			input := typ + n
			if ok && label != "" {
				input = label
			}
			u := units[typ]
			s := Sensor{ID: name + "/" + dev + "/" + input, Type: typ, Label: input, Unit: u.unit}
			v, ok, err := readInt(prefix + "_input")
			if err != nil {
				s.Err = err.Error()
			} else if !ok {
				s.Err = typ + n + "_input: it is no longer there"
			}
			s.Value = float64(v) / u.div
			scale := func(x int64) float64 { return float64(x) / u.div }
			if typ == "temp" || typ == "in" || typ == "curr" || typ == "power" {
				if x, ok, _ := readInt(prefix + "_max"); ok {
					s.DriverWarn, s.HasWarn, s.WarnFrom = scale(x), true, "driver"
				}
				if x, ok, _ := readInt(prefix + "_crit"); ok {
					s.DriverCrit, s.HasCrit, s.CritFrom = scale(x), true, "driver"
				}
			}
			if typ == "fan" {
				if x, ok, _ := readInt(prefix + "_min"); ok {
					s.Min, s.HasMin = float64(x), true
				}
			}
			for _, flag := range []string{"_alarm", "_fault"} {
				if x, ok, _ := readInt(prefix + flag); ok && x == 1 {
					s.Alarm = true
				}
			}
			out = append(out, t.unique(used, s))
		}
	}
	markAmbiguous(out, used)
	return out
}

// unique keeps two inputs of one device that share a label apart.
func (Tree) unique(used map[string]int, s Sensor) Sensor {
	s.base = s.ID
	used[s.ID]++
	if n := used[s.ID]; n > 1 {
		s.ID += "#" + strconv.Itoa(n)
	}
	return s
}

// markAmbiguous flags every sensor whose id was shared with another's: the ordinal (or which of the two
// holds the bare id) follows the order the kernel found the devices in, which can differ after a
// reboot, so an override on such an id may land on the other sensor.
func markAmbiguous(out []Sensor, used map[string]int) {
	for i := range out {
		if used[out[i].base] > 1 {
			out[i].Ambiguous = true
		}
	}
}

// ReadThermal reads the thermal zones. A zone's passive or hot trip point is its warning limit, the
// critical one less 5 C its critical limit (the kernel powers off at the trip itself).
func (t Tree) ReadThermal() []Sensor {
	zones, _ := filepath.Glob(filepath.Join(t.Thermal, "thermal_zone*"))
	sort.Slice(zones, func(i, j int) bool { return zoneNum(zones[i]) < zoneNum(zones[j]) })
	var out []Sensor
	seen := map[string]int{}
	for _, z := range zones {
		typ, _ := readStr(filepath.Join(z, "type"))
		if typ == "" {
			typ = filepath.Base(z)
		}
		seen[typ]++
		id := "thermal/" + typ
		if seen[typ] > 1 {
			id += "-" + strconv.Itoa(seen[typ])
		}
		s := Sensor{ID: id, Type: "thermal-zone", Label: typ, Unit: "C", base: "thermal/" + typ}
		v, ok, err := readInt(filepath.Join(z, "temp"))
		if err != nil {
			s.Err = err.Error()
		} else if !ok {
			s.Err = "temp: it is no longer there"
		}
		s.Value = float64(v) / 1000
		for i := 0; i < 32; i++ {
			tt, ok := readStr(filepath.Join(z, fmt.Sprintf("trip_point_%d_type", i)))
			if !ok {
				break
			}
			x, ok, _ := readInt(filepath.Join(z, fmt.Sprintf("trip_point_%d_temp", i)))
			if !ok {
				continue
			}
			c := float64(x) / 1000
			switch tt {
			case "passive", "hot":
				if !s.HasWarn {
					s.DriverWarn, s.HasWarn, s.WarnFrom = c, true, "trip point"
				}
			case "critical":
				s.DriverCrit, s.HasCrit, s.CritFrom = c-5, true, "trip point"
			}
		}
		out = append(out, s)
	}
	for i := range out {
		if seen[strings.TrimPrefix(out[i].base, "thermal/")] > 1 {
			out[i].Ambiguous = true
		}
	}
	return out
}

func zoneNum(p string) int {
	n, _ := strconv.Atoi(strings.TrimPrefix(filepath.Base(p), "thermal_zone"))
	return n
}

// Counters are the monotonic error counts and the memory figures at one reading.
type Counters struct {
	Throttle     int64            // core + package throttle counts over all processors
	ThrottleBy   map[string]int64 // each count by its file, cpuN/core and cpuN/package
	ThrottleSeen bool             // the kernel exposes them at all
	CE, UE       map[string]int64 // by memory controller
	MemTotal     int64
	MemAvail     int64
	OOMKill      int64
	OOMKillSeen  bool
	MemInfoSeen  bool
}

// ReadCounters reads the throttle counts, EDAC, memory and OOM kills.
func (t Tree) ReadCounters() Counters {
	c := Counters{CE: map[string]int64{}, UE: map[string]int64{}}
	files, _ := filepath.Glob(filepath.Join(t.CPU, "cpu*", "thermal_throttle", "*_throttle_count"))
	c.ThrottleBy = map[string]int64{}
	for _, f := range files {
		if n, ok, _ := readInt(f); ok {
			c.Throttle += n
			c.ThrottleSeen = true
			c.ThrottleBy[filepath.Base(filepath.Dir(filepath.Dir(f)))+"/"+filepath.Base(f)] = n
		}
	}
	mcs, _ := filepath.Glob(filepath.Join(t.Edac, "mc*"))
	for _, mc := range mcs {
		name := filepath.Base(mc)
		if n, ok, _ := readInt(filepath.Join(mc, "ce_count")); ok {
			c.CE[name] = n
		}
		if n, ok, _ := readInt(filepath.Join(mc, "ue_count")); ok {
			c.UE[name] = n
		}
	}
	if b, err := os.ReadFile(t.MemInfo); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			f := strings.Fields(l)
			if len(f) < 2 {
				continue
			}
			n, _ := strconv.ParseInt(f[1], 10, 64)
			switch f[0] {
			case "MemTotal:":
				c.MemTotal, c.MemInfoSeen = n<<10, true
			case "MemAvailable:":
				c.MemAvail = n << 10
			}
		}
	}
	if b, err := os.ReadFile(t.VmStat); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if f := strings.Fields(l); len(f) == 2 && f[0] == "oom_kill" {
				c.OOMKill, _ = strconv.ParseInt(f[1], 10, 64)
				c.OOMKillSeen = true
			}
		}
	}
	return c
}

// Limits are one sensor's override.
type Limits struct {
	Warn, Crit       float64
	HasWarn, HasCrit bool
	Ignore           bool
	// Comment is why it is ignored, shown beside the sensor.
	Comment string
}

// Judged is a sensor with the limits it is judged against.
type Judged struct {
	Sensor
	Warn, Crit         float64
	HasWarn, HasCrit   bool
	WarnFrom, CritFrom string // override, driver, trip point, none
	Judged             bool
	// Ignored says an override tells the box to leave this sensor alone, and IgnoreComment is why.
	Ignored       bool
	IgnoreComment string
	// NoProbe says the reading is what a chip with nothing wired to it gives, so it is not a temperature.
	NoProbe bool
}

// noProbe reports a temperature that is no reading: a chip input with no sensor on it reads far below any real
// temperature, or at the top of its range (127 and the like) where it has no limit that could say otherwise. A
// temperature with a limit is never taken for one at the top of its range: a hot one must still alarm.
func noProbe(s Sensor) bool {
	if s.Err != "" || (s.Type != "temp" && s.Type != "thermal-zone") {
		return false
	}
	return NoProbeReading(s.Value, s.HasWarn || s.HasCrit)
}

// NoProbeReading is the rule for a temperature in degrees C, and whether the input has a limit.
func NoProbeReading(c float64, limited bool) bool {
	return c <= -55 || (c >= 127 && !limited)
}

// Judge applies an override over the driver's limits (A-1502). A temperature with no limit at all is
// shown and not judged; so is an ignored sensor.
func Judge(s Sensor, o Limits, hasOverride bool) Judged {
	j := Judged{Sensor: s, Warn: s.DriverWarn, Crit: s.DriverCrit, HasWarn: s.HasWarn, HasCrit: s.HasCrit, WarnFrom: s.WarnFrom, CritFrom: s.CritFrom}
	if hasOverride {
		if o.HasWarn {
			j.Warn, j.HasWarn, j.WarnFrom = o.Warn, true, "override"
		}
		if o.HasCrit {
			j.Crit, j.HasCrit, j.CritFrom = o.Crit, true, "override"
		}
	}
	if !j.HasWarn {
		j.WarnFrom = "none"
	}
	if !j.HasCrit {
		j.CritFrom = "none"
	}
	// Only a measured value is compared with limits; a fan, an intrusion switch and a driver flag are judged by their own rules.
	j.Judged = (j.HasWarn || j.HasCrit) && (s.Type == "temp" || s.Type == "thermal-zone" || s.Type == "in" || s.Type == "curr" || s.Type == "power")
	if s.Type == "fan" || s.Type == "intrusion" {
		j.Judged = true
	}
	if noProbe(s) {
		j.NoProbe, j.Judged = true, false
	}
	if hasOverride && o.Ignore {
		j.Judged, j.Ignored, j.IgnoreComment = false, true, o.Comment
	}
	return j
}
