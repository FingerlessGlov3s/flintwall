package host

import (
	"strconv"
	"strings"

	"flintwall.org/flintwall/internal/container/spec"
)

// propVal is one property as `zfs get -Hp -o property,value,source` says it.
type propVal struct{ value, source string }

// parseProps reads that command's output, one tab-separated line a property.
func parseProps(out string) map[string]propVal {
	m := map[string]propVal{}
	for _, l := range strings.Split(out, "\n") {
		f := strings.Split(strings.TrimRight(l, "\r"), "\t")
		if len(f) >= 3 {
			m[f[0]] = propVal{strings.TrimSpace(f[1]), strings.TrimSpace(f[2])}
		}
	}
	return m
}

// volumePropNames is every property volumeProps looks at, read with one zfs process for all of them
// (a mount used to cost one process a property, under the manager's lock).
var volumePropNames = []string{"refquota", "exec", "refreservation", VolKeepProp, "compression", "recordsize"}

// volumePropPlan says what to set and what to inherit so a volume dataset's properties follow its
// mount row, given what they are now. exec is on, there is no reservation, and compression and
// recordsize are inherited unless the row sets them; a property already right is left alone, as zfs
// set on it would be a write for nothing.
func volumePropPlan(m spec.Mount, have map[string]propVal) (set [][2]string, inherit []string) {
	exec := "on"
	if m.NoExec {
		exec = "off"
	}
	keep := "off"
	if m.Keep {
		keep = "on"
	}
	resv := "none"
	if m.Reservation > 0 {
		resv = strconv.FormatInt(m.Reservation, 10)
	}
	want := [][2]string{{"refquota", strconv.FormatInt(m.Quota, 10)}, {"exec", exec}, {"refreservation", resv}, {VolKeepProp, keep}}
	if m.Compression != "" && m.Compression != "inherit" {
		comp := m.Compression
		if comp == "none" {
			comp = "off" // ZFS's own word for no compression
		}
		want = append(want, [2]string{"compression", comp})
	} else {
		inherit = append(inherit, "compression")
	}
	if m.Recordsize > 0 {
		want = append(want, [2]string{"recordsize", strconv.FormatInt(m.Recordsize, 10)})
	} else {
		inherit = append(inherit, "recordsize")
	}
	for _, kv := range want {
		if got, ok := have[kv[0]]; ok && (got.value == kv[1] || (kv[1] == "none" && got.value == "0")) {
			continue
		}
		set = append(set, kv)
	}
	var inh []string
	for _, p := range inherit {
		if got, ok := have[p]; ok && got.source != "local" {
			continue
		}
		inh = append(inh, p)
	}
	return set, inh
}

// VolKeepProp is the user property on a volume dataset that says whether it outlives its row
// (keep-on-remove), so a start after the row has gone knows what to do with it.
const VolKeepProp = "flintwall:keep"
