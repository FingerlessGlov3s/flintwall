package system

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"flintwall.org/flintwall/internal/schema"
)

// CPUPath is /system/cpu: the processor's speed policy (settings/platform.md, A-2732).
const CPUPath = "/system/cpu"

var freqPattern = regexp.MustCompile(`^([0-9]+(?:\.[0-9]+)?)\s*(kHz|MHz|GHz)$`)

// ParseFrequency reads a frequency such as 800MHz, 1.2GHz or 1200000kHz as kilohertz, the unit the
// kernel's cpufreq files use. Units are matched case-insensitively. A value that is not a whole
// number of kilohertz, or is zero, is refused.
func ParseFrequency(s string) (int64, error) {
	s = strings.TrimSpace(s)
	m := freqPattern.FindStringSubmatch(canonUnit(s))
	if m == nil {
		return 0, errors.New("must be a frequency such as 800MHz or 1.2GHz")
	}
	scale := map[string]int64{"kHz": 1, "MHz": 1000, "GHz": 1000000}[m[2]]
	whole, frac, _ := strings.Cut(m[1], ".")
	n, err := strconv.ParseInt(whole, 10, 64)
	if err != nil || n > 1<<40 {
		return 0, errors.New("is too large to be a frequency")
	}
	khz := n * scale
	if frac != "" {
		// The fraction in kilohertz must come out whole: 1.2GHz is 200000, 1.0000005GHz is not.
		digits := 0
		for s := scale; s > 1; s /= 10 {
			digits++
		}
		if len(frac) > digits && strings.Trim(frac[digits:], "0") != "" {
			return 0, errors.New("must be a whole number of kilohertz")
		}
		for len(frac) < digits {
			frac += "0"
		}
		if digits > 0 {
			f, _ := strconv.ParseInt(frac[:digits], 10, 64)
			khz += f
		}
	}
	if khz <= 0 {
		return 0, errors.New("must be above zero")
	}
	return khz, nil
}

func canonUnit(s string) string {
	for _, u := range []string{"kHz", "MHz", "GHz"} {
		if len(s) > len(u) && strings.EqualFold(s[len(s)-len(u):], u) {
			return s[:len(s)-len(u)] + u
		}
	}
	return s
}

// FormatFrequency writes kilohertz in the largest unit that holds it exactly: 800000 is 800MHz, 1200000
// is 1.2GHz, 1234567 is 1234567kHz.
func FormatFrequency(khz int64) string {
	switch {
	case khz%1000000 == 0:
		return fmt.Sprintf("%dGHz", khz/1000000)
	case khz >= 1000000 && khz%1000 == 0:
		return strings.TrimRight(fmt.Sprintf("%d.%03d", khz/1000000, khz%1000000/1000), "0") + "GHz"
	case khz%1000 == 0:
		return fmt.Sprintf("%dMHz", khz/1000)
	}
	return fmt.Sprintf("%dkHz", khz)
}

// cpuCoreStatus is one core as the status shows it, its clocks in hertz so a client writes them in its own unit
// (A-4663). A part the kernel does not give for the core is left out.
var cpuCoreStatus = schema.Record(
	schema.StatusField{Name: "core", Type: schema.ID, Help: "The core's number, as the kernel counts them from 0."},
	schema.StatusField{Name: "governor", Type: schema.String(64), Help: "The governor the core holds now."},
	schema.StatusField{Name: "min-frequency", Type: schema.Gauge("hz"), Help: "The lowest the core's clock may drop to now."},
	schema.StatusField{Name: "max-frequency", Type: schema.Gauge("hz"), Help: "The highest the core's clock may rise to now."},
	schema.StatusField{Name: "frequency", Type: schema.Gauge("hz"), Help: "The core's clock as the kernel last read it."},
	schema.StatusField{Name: "hardware-max-frequency", Type: schema.Gauge("hz"), Help: "The highest clock the core supports."},
	schema.StatusField{Name: "energy-preference", Type: schema.String(64), Help: "The core's energy preference, where the driver has one."},
)

// cpuFrequency is a frequency, stored in one form.
var cpuFrequency = sample(schema.Canonical(24, func(s string) (string, error) {
	khz, err := ParseFrequency(s)
	if err != nil {
		return "", err
	}
	return FormatFrequency(khz), nil
}), "800MHz")

// cpuWord is a governor or an energy preference: the kernel's own word, whose list is the machine's
// and so is checked in the core (E-CPU-1, E-CPU-4).
var cpuWord = sample(schema.Matching(64, `^[a-z0-9_-]+$`, "must be one of the words the kernel lists, such as performance or powersave"), "powersave")

// CPU is /system/cpu (settings/platform.md).
var CPU = schema.Object{
	Path: CPUPath, Title: "CPU", Kind: schema.Singleton,
	Help: "The processor's speed policy on real hardware: the governor, how low and how high the clock may go, and the energy preference. One policy for every core. A setting left unset is not written, and the kernel's value stays and is shown.",
	Fields: []schema.Field{
		{Name: "governor", Type: cpuWord, Impact: live, Group: general,
			Help: "The cpufreq governor, one of available-governors. performance holds the clock at the highest the limits allow. powersave on intel_pstate still follows load, with energy-preference setting how fast it climbs. Unset leaves the kernel's."},
		{Name: "min-frequency", Type: cpuFrequency, Impact: live, Group: general,
			Help: "The lowest the clock may drop to, such as 800MHz or 1.2GHz, within the processor's range. Equal to max-frequency it pins the clock. Under the performance governor it changes nothing a reader can see. Unset leaves the kernel's."},
		{Name: "max-frequency", Type: cpuFrequency, Impact: live, Group: general,
			Help: "The highest the clock may rise to, for a quiet or cool box, within the processor's range and not below min-frequency. Unset leaves the kernel's."},
		{Name: "energy-preference", Type: cpuWord, Impact: live, Group: general,
			Help: "How fast the clock climbs, one of energy-preferences-available, such as performance, balance_performance, balance_power, power or default. Only where the driver has one (intel_pstate, amd-pstate). Unset leaves the kernel's."},
	},
	Status: []schema.StatusField{
		{Name: "supported", Type: schema.String(256), Help: "yes or no. No says why: no cpufreq on this machine, as on a virtual machine, or a driver that offers no control."},
		{Name: "driver", Type: schema.String(64), Help: "The cpufreq driver, such as intel_pstate, amd-pstate or acpi-cpufreq."},
		{Name: "available-governors", Type: schema.List(schema.String(64), 0), Help: "The governors this machine offers: what governor accepts here."},
		{Name: "energy-preferences-available", Type: schema.List(schema.String(64), 0), Help: "The energy preferences this driver offers. Empty where it has none."},
		{Name: "hardware-min-frequency", Type: schema.String(24), Help: "The lowest frequency any core supports: the floor for both limits. On a processor with two kinds of core it is the lowest of them; a core whose own floor is higher is held to it."},
		{Name: "hardware-max-frequency", Type: schema.String(24), Help: "The highest frequency any core supports: the ceiling for both limits. On a processor with two kinds of core it is the highest of them; a core whose own top is lower is held to it."},
		{Name: "governor", Type: schema.String(64), Help: "The governor the first core holds now."},
		{Name: "min-frequency", Type: schema.String(24), Help: "The minimum the first core holds now."},
		{Name: "max-frequency", Type: schema.String(24), Help: "The maximum the first core holds now."},
		{Name: "energy-preference", Type: schema.String(64), Help: "The energy preference the first core holds now. Empty where the driver has none."},
		{Name: "cpu", Type: schema.List(cpuCoreStatus, 0), Help: "Each core: its number, governor, the limits it holds, its clock now and its energy preference."},
		{Name: "turbo", Type: schema.String(64), Help: "supported, enabled or disabled, or not reported by this driver. Read-only: it is shown and not set."},
		{Name: "idle-driver", Type: schema.String(64), Help: "The cpuidle driver, which deep idle states the box uses. Empty when there is none."},
		{Name: "idle-governor", Type: schema.String(64), Help: "The cpuidle governor. Empty when there is none."},
		{Name: "mismatch", Type: schema.List(schema.String(256), 0), Help: "Each core whose value differs from the config, with the value the kernel holds. An alarm stands while there is one."},
	},
	Validate: func(c *schema.RowCheck) {
		var lo, hi int64
		var errLo, errHi error
		minV, maxV := c.Row.Get("min-frequency"), c.Row.Get("max-frequency")
		if !minV.IsZero() {
			lo, errLo = ParseFrequency(minV.Str())
		}
		if !maxV.IsZero() {
			hi, errHi = ParseFrequency(maxV.Str())
		}
		if !minV.IsZero() && !maxV.IsZero() && errLo == nil && errHi == nil && lo > hi {
			c.Error("E-CPU-2", "min-frequency", "min-above-max", fmt.Sprintf("min-frequency %s is above max-frequency %s; lower the minimum or raise the maximum", minV.Str(), maxV.Str()))
		}
		if g := c.Row.Get("governor"); !g.IsZero() && g.Str() == "performance" && !minV.IsZero() {
			c.Warn("W-CPU-2", "min-frequency", "ignored", "min-frequency is ignored under the performance governor")
		}
	},
}
