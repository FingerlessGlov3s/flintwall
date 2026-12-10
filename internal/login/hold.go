package login

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// The hold on logins while a keep-auth carry is decided (A-1940, KEEPAUTH-WINDOW-1).
//
// With keep-auth, the version that boots has the newer version's users and keys only once its core
// has applied the carried file, after the boot's own apply has written the login cache from this
// version's config. In between, the cache has this version's own users, as it had when it was left:
// a root key login made then reached a shell. So while a keep-auth file for this version is waiting,
// the helpers refuse every login (SSH keys, principals and passwords, the console, the rescue shell
// and rescue log): the boot sets the hold before sshd and the consoles start, and the core lifts it
// once the carry is decided, applied or refused.
//
// The hold is bounded, so a core that never gets there can't keep the box shut: it lasts HoldSeconds
// from when it was set, by the boot clock (CLOCK_BOOTTIME, which /proc/uptime reads), which a wall
// clock step at boot doesn't move. Past that the helpers let logins through on whatever the cache
// has, each saying so on stderr, which sshd and the system log keep, and the core raises the
// keep-auth alarm when it lifts a hold that had run out. The file is on /run, so it never outlives a
// boot, and a core that starts again keeps the deadline it finds rather than setting a new one.

// HoldPath is the hold's file.
const HoldPath = "/run/flintwall/login-hold"

// HoldSeconds is how long a hold lasts at most, from when it was set.
const HoldSeconds = 120

// HoldUnreadableUntil is the boot-clock second a hold whose file can't be read lasts until: such a
// file is a hold (fail closed), bounded as one set at boot would be, with room for a slow boot.
const HoldUnreadableUntil = 300

// HoldState is what a hold file says now.
type HoldState int

const (
	// NotHeld: no hold file.
	NotHeld HoldState = iota
	// Held: logins are refused.
	Held
	// Lapsed: there is a hold, and its time has run out, so logins go on.
	Lapsed
)

// Hold is a hold read from its file: until is a boot-clock second.
type Hold struct {
	State HoldState
	Until float64
	// SetBy says what set it: "boot" or "core".
	SetBy string
	// Bad is why the file couldn't be read, when it couldn't.
	Bad string
}

// BootClock reads the boot clock, in seconds since boot. Off Linux there is none: an error, and a
// hold then holds (fail closed).
var BootClock = bootClock

func bootClock() (float64, error) {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0, err
	}
	f := strings.Fields(string(data))
	if len(f) == 0 {
		return 0, errors.New("/proc/uptime is empty")
	}
	return strconv.ParseFloat(f[0], 64)
}

// ReadHold reads the hold at path, against the boot clock now.
func ReadHold(path string, clock func() (float64, error)) Hold {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return Hold{State: NotHeld}
	}
	h := Hold{State: Held, Until: HoldUnreadableUntil}
	if err != nil {
		h.Bad = err.Error()
	} else {
		until, by, perr := parseHold(string(data))
		if perr != nil {
			h.Bad = perr.Error()
		} else {
			h.Until, h.SetBy = until, by
		}
	}
	now, err := clock()
	if err != nil {
		// No clock, no bound to measure: held.
		if h.Bad == "" {
			h.Bad = "the boot clock can't be read: " + err.Error()
		}
		return h
	}
	if now >= h.Until {
		h.State = Lapsed
	}
	return h
}

func parseHold(text string) (float64, string, error) {
	until, by, found := 0.0, "", false
	for _, l := range strings.Split(text, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), "=")
		if !ok {
			continue
		}
		switch k {
		case "until":
			n, err := strconv.ParseFloat(v, 64)
			if err != nil || n < 0 {
				return 0, "", fmt.Errorf("until=%q is not a boot-clock second", v)
			}
			until, found = n, true
		case "set-by":
			by = v
		}
	}
	if !found {
		return 0, "", errors.New("it has no until= line")
	}
	return until, by, nil
}

// SetHold holds logins for HoldSeconds from now, unless a hold is there already, which is kept as it
// is: a core that starts again within one boot doesn't push the deadline on. It says whether it set
// one, and the hold in force.
func SetHold(path, by string, clock func() (float64, error)) (bool, Hold, error) {
	if h := ReadHold(path, clock); h.State != NotHeld {
		return false, h, nil
	}
	now, err := clock()
	if err != nil {
		return false, Hold{}, err
	}
	until := float64(int64(now) + HoldSeconds)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return false, Hold{}, err
	}
	text := fmt.Sprintf("until=%d\nset-by=%s\n", int64(until), by)
	if err := writeAtomic(path, []byte(text), 0o644, -1); err != nil {
		return false, Hold{}, err
	}
	return true, Hold{State: Held, Until: until, SetBy: by}, nil
}

// LiftHold removes the hold, and returns it as it was just before.
func LiftHold(path string, clock func() (float64, error)) (Hold, error) {
	h := ReadHold(path, clock)
	if h.State == NotHeld {
		return h, nil
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return h, err
	}
	return h, nil
}

// HoldRefusal is a held login's reason, in its record and on stderr: short, as a record keeps 64 bytes.
const HoldRefusal = "held at start until the carried users and keys are in"

// BootTime is a moment by the boot clock: the boot it was in, and the second since that boot began.
type BootTime struct {
	ID    string  `json:"boot-id"`
	Clock float64 `json:"boot-clock"`
}

// BootNow reads the boot id and the boot clock now, for a lockout (A-3610). It says false where there is no
// boot clock, and then the wall clock decides. A test stands in for it.
var BootNow = func() (BootTime, bool) {
	clock, err := BootClock()
	if err != nil {
		return BootTime{}, false
	}
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	id := strings.TrimSpace(string(b))
	if err != nil || id == "" {
		return BootTime{}, false
	}
	return BootTime{ID: id, Clock: clock}, true
}
