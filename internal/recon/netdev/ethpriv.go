package netdev

import (
	"errors"
	"slices"
	"sort"
	"strings"
)

// A driver's private flags (ethtool --show-priv-flags): switches the driver names itself, such as
// disable-fw-lldp on i40e, which stops the card's firmware answering LLDP frames before the kernel
// sees them. The names are the driver's, read from its ETH_SS_PRIV_FLAGS string set, bit i of the
// flag word being string i. A row's priv-flags set is name=on|off items, each held as the knob
// "priv-flag:<name>" with the value on or off (NIC-PRIVFLAGS-1). A name the driver lacks is refused
// at the commit's check, naming the names it has, and what the driver holds is shown in status.

// privKnob is the prefix of a private flag's knob.
const privKnob = "priv-flag:"

// privMaxFlags is how many flags the kernel's 32-bit word holds.
const privMaxFlags = 32

// privIO is the driver's private flags: the names, the flag word, and a write of it. The real one
// is the ethtool ioctl (ethpriv_linux.go) and the tests' is a fake driver.
type privIO struct {
	names func() ([]string, error)
	get   func() (uint32, error)
	set   func(uint32) error
}

// privItems is a row's priv-flags as knobs, in canonical form: the name and on or off.
func privItems(items []string) map[string]string {
	out := map[string]string{}
	for _, it := range items {
		name, v, _ := strings.Cut(it, "=")
		out[privKnob+name] = v
	}
	return out
}

// readPriv reads the driver's flag names and their state into e. A driver with no private flags
// has no names and no error, as the kernel leaves the string set out. One that can't be read keeps
// its reason, which a row asking for a flag is refused with.
func readPriv(io privIO, e *EthInfo) {
	e.PrivNames, e.PrivErr = nil, ""
	names, err := io.names()
	if err != nil {
		e.PrivErr = err.Error()
		return
	}
	if len(names) == 0 {
		return
	}
	if len(names) > privMaxFlags {
		names = names[:privMaxFlags]
	}
	bits, err := io.get()
	if err != nil {
		e.PrivErr = err.Error()
		return
	}
	for i, n := range names {
		if n == "" {
			continue
		}
		e.PrivNames = append(e.PrivNames, n)
		e.Knobs[privKnob+n] = privOnOff(bits&(1<<i) != 0)
	}
}

// privLack is why a flag the driver doesn't hold can't be set: its reason when the flags couldn't
// be read, or that it has none, or the names it has.
func privLack(name string, e EthInfo) string {
	switch {
	case e.PrivErr != "":
		return e.PrivErr
	case len(e.PrivNames) == 0:
		return "E-ETH-PRIVFLAG-DRIVER: the driver has no private flags, so it can't take " + name
	}
	return "E-ETH-PRIVFLAG-DRIVER: the driver has no private flag " + name + ", only " + strings.Join(e.PrivNames, ", ")
}

// privWord gives the flag word with the flags that changed set as the row wants them and the rest
// as they were, so one the row doesn't name is left alone.
func privWord(names []string, cur uint32, want map[string]string, changed map[string]bool) (uint32, error) {
	word := cur
	for k := range changed {
		name, ok := strings.CutPrefix(k, privKnob)
		if !ok {
			continue
		}
		i := slices.Index(names, name)
		if i < 0 || i >= privMaxFlags {
			return 0, errors.New("the driver has no private flag " + name)
		}
		if want[k] == "on" {
			word |= 1 << i
		} else {
			word &^= 1 << i
		}
	}
	return word, nil
}

// writePriv writes the flags that changed in one call, as a change can reset the NIC. It reads the
// word and the names again first, so a flag the row doesn't name keeps the state it has now.
func writePriv(io privIO, want map[string]string, changed map[string]bool) error {
	names, err := io.names()
	if err != nil {
		return err
	}
	cur, err := io.get()
	if err != nil {
		return err
	}
	word, err := privWord(names, cur, want, changed)
	if err != nil {
		return err
	}
	if word == cur {
		return nil
	}
	return io.set(word)
}

// privStatus lists what the driver holds, as name=on|off in the driver's order, for status.
func privStatus(e EthInfo) []string {
	out := make([]string, 0, len(e.PrivNames))
	for _, n := range e.PrivNames {
		if v, ok := e.Knobs[privKnob+n]; ok {
			out = append(out, n+"="+v)
		}
	}
	return out
}

// privRefusals are the flags a row sets that the driver lacks, for status's driver-refuses.
func privRefusals(want map[string]string, e EthInfo) []string {
	var out []string
	for k := range want {
		name, ok := strings.CutPrefix(k, privKnob)
		if !ok {
			continue
		}
		if _, have := e.Knobs[k]; !have {
			out = append(out, "priv-flags: "+privLack(name, e))
		}
	}
	sort.Strings(out)
	return out
}

func privOnOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}
