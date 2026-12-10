package box

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ParseListening reads /proc/net/tcp or tcp6 and returns the sockets in LISTEN, as [addr]:port.
// The kernel writes each address as words in host order, which is little-endian on every box
// Flintwall runs on.
func ParseListening(text string) []netip.AddrPort {
	var out []netip.AddrPort
	for i, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if i == 0 || len(f) < 4 || f[3] != "0A" {
			continue
		}
		a, p, ok := strings.Cut(f[1], ":")
		if !ok {
			continue
		}
		raw, err := hex.DecodeString(a)
		if err != nil || (len(raw) != 4 && len(raw) != 16) {
			continue
		}
		for w := 0; w < len(raw); w += 4 {
			binary.BigEndian.PutUint32(raw[w:], binary.LittleEndian.Uint32(raw[w:]))
		}
		port, err := strconv.ParseUint(p, 16, 16)
		if err != nil {
			continue
		}
		addr, _ := netip.AddrFromSlice(raw)
		out = append(out, netip.AddrPortFrom(addr.Unmap(), uint16(port)))
	}
	return out
}

// Listening is every TCP socket listening on an address other than loopback, both families.
// An unspecified address stands for every address the box has.
func (p Paths) Listening() map[string]bool {
	out := map[string]bool{}
	for _, f := range []string{"tcp", "tcp6"} {
		b, err := os.ReadFile(filepath.Join(p.ProcNet, f))
		if err != nil {
			continue
		}
		for _, ap := range ParseListening(string(b)) {
			if !ap.Addr().IsLoopback() {
				out[ap.String()] = true
			}
		}
	}
	return out
}

// ManagementPorts are the ports management listens on: sshd's Port lines in the config the core
// writes, 22 when it has none or there's no config yet, and the web and API services' HTTPS ports. Only these are the trial's "management":
// anything else listening, such as a test's own listener or a tool, isn't expected back after the
// reboot (round 11: test 16's listener on 2323 failed every trial).
func (p Paths) ManagementPorts() map[uint16]bool {
	ports := map[uint16]bool{}
	b, err := os.ReadFile(p.SSHDConfig)
	if err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			f := strings.Fields(l)
			if len(f) == 2 && strings.EqualFold(f[0], "Port") {
				if n, err := strconv.ParseUint(f[1], 10, 16); err == nil {
					ports[uint16(n)] = true
				}
			}
		}
	}
	if len(ports) == 0 {
		ports[22] = true
	}
	// The web and API services' HTTPS ports are management too (A-1562): a release that breaks them
	// must not pass the trial. Not the redirect's port, which is no way in.
	if b, err := os.ReadFile(p.WebSettings); err == nil {
		var s struct {
			Web     bool `json:"web-enabled"`
			API     bool `json:"api-enabled"`
			Port    int  `json:"port"`
			APIPort int  `json:"api-port"`
		}
		if json.Unmarshal(b, &s) == nil {
			if s.Web && s.Port > 0 && s.Port < 65536 {
				ports[uint16(s.Port)] = true
			}
			if s.API && s.APIPort > 0 && s.APIPort < 65536 {
				ports[uint16(s.APIPort)] = true
			}
		}
	}
	return ports
}

// Management is the listening sockets on management's ports, sorted.
func Management(listening map[string]bool, ports map[uint16]bool) []string {
	var out []string
	for a := range listening {
		ap, err := netip.ParseAddrPort(a)
		if err == nil && ports[ap.Port()] {
			out = append(out, a)
		}
	}
	sort.Strings(out)
	return out
}

func (p Paths) sysctl(name string) bool {
	b, err := os.ReadFile(filepath.Join(p.ProcSys, filepath.FromSlash(name)))
	return err == nil && strings.TrimSpace(string(b)) == "1"
}

// Forwarding reads both families' forwarding switches.
func (p Paths) Forwarding() (v4, v6 bool) {
	return p.sysctl("net/ipv4/ip_forward"), p.sysctl("net/ipv6/conf/all/forwarding")
}

// PhysicalMACs are the hardware addresses of interfaces with a device behind them, which is what
// a physical port is, with whether each is up.
func (p Paths) PhysicalMACs() map[string]bool {
	out := map[string]bool{}
	ents, _ := os.ReadDir(p.SysNet)
	for _, e := range ents {
		dir := filepath.Join(p.SysNet, e.Name())
		if _, err := os.Stat(filepath.Join(dir, "device")); err != nil {
			continue
		}
		mac, err := os.ReadFile(filepath.Join(dir, "address"))
		if err != nil {
			continue
		}
		state, _ := os.ReadFile(filepath.Join(dir, "operstate"))
		out[strings.ToLower(strings.TrimSpace(string(mac)))] = strings.TrimSpace(string(state)) == "up"
	}
	return out
}

// Mounted lists mount points.
func (p Paths) Mounted() map[string]bool {
	out := map[string]bool{}
	b, _ := os.ReadFile(p.Mounts)
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) >= 2 {
			out[f[1]] = true
		}
	}
	return out
}

// MountsUnder lists, from a mount table, the mount points that are one of dirs or below one, the deepest
// first, so they can be unmounted in order.
func MountsUnder(table string, dirs ...string) []string {
	var out []string
	for _, l := range strings.Split(table, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		for _, d := range dirs {
			if f[1] == d || strings.HasPrefix(f[1], d+"/") {
				out = append(out, f[1])
				break
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return strings.Count(out[i], "/") > strings.Count(out[j], "/") })
	return out
}

// ReleaseTargets lists what a killed fw-update may have left mounted: everything under dirs, and every
// ESP it mounted at <run>/esp-<partition>. A read-write ESP left mounted makes preflight's read-only
// mount of the same device fail, and with it every install.
func ReleaseTargets(table, run string, dirs []string) []string {
	all := slices.Clone(dirs)
	for _, l := range strings.Split(table, "\n") {
		f := strings.Fields(l)
		if len(f) >= 2 && path.Dir(f[1]) == run && strings.HasPrefix(path.Base(f[1]), "esp-") {
			all = append(all, f[1])
		}
	}
	return MountsUnder(table, all...)
}

// SplitESPMounts splits ReleaseTargets' answer into the ESPs mounted at <run>/esp-<partition> and the rest.
func SplitESPMounts(targets []string, run string) (esp, other []string) {
	for _, m := range targets {
		if path.Dir(m) == run && strings.HasPrefix(path.Base(m), "esp-") {
			esp = append(esp, m)
		} else {
			other = append(other, m)
		}
	}
	return esp, other
}

// releaseESPMounts unmounts stale ESP mounts only while it holds the ESP lock, taken without waiting: a
// reader's verify mounts an ESP under that lock, and unmounting it from under the reader makes its report
// say the ESP is not whole. With the lock held by another, the mounts are left and the next
// release takes them.
func releaseESPMounts(esp []string, lock func() (func(), error), umount func(string) error) error {
	if len(esp) == 0 {
		return nil
	}
	unlock, err := lock()
	if err != nil {
		return nil // held: somebody is using an ESP right now
	}
	defer unlock()
	var errs []error
	for _, m := range esp {
		if err := umount(m); err != nil {
			errs = append(errs, fmt.Errorf("unmounting %s: %w", m, err))
		}
	}
	return errors.Join(errs...)
}

// Unclean is A-83's count of boots in a row that ended with no shutdown, as fw-mounts wrote it at
// this boot.
func (p Paths) Unclean() int {
	s, _ := readText(p.BootRun)
	f := strings.Fields(s)
	if len(f) == 0 {
		return 0
	}
	n, _ := strconv.Atoi(f[0])
	return n
}

// Booted is when this boot's kernel started, from the uptime and the clock now. ok is false when the
// uptime can't be read.
func (p Paths) Booted(now time.Time) (t time.Time, ok bool) {
	s, _ := readText(p.Uptime)
	f := strings.Fields(s)
	if len(f) == 0 {
		return time.Time{}, false
	}
	secs, err := strconv.ParseFloat(f[0], 64)
	if err != nil || secs < 0 {
		return time.Time{}, false
	}
	return now.Add(-time.Duration(secs * float64(time.Second))), true
}

// timerOf names the timer in sysfs (watchdogN) that driver made: the one whose device's driver is
// that module, or, for a driver that registers its timer with no device (it87_wdt does), the only
// timer with no device link, once the other drivers are unloaded. Anything else is refused, as
// arming the wrong timer would prove nothing about this one (A-1952).
func timerOf(sys, driver string) (string, error) {
	ents, _ := os.ReadDir(sys)
	var unowned []string
	for _, e := range ents {
		mod, err := os.Readlink(filepath.Join(sys, e.Name(), "device", "driver", "module"))
		if err != nil {
			unowned = append(unowned, e.Name())
			continue
		}
		if filepath.Base(mod) == driver {
			return e.Name(), nil
		}
	}
	if len(unowned) == 1 {
		return unowned[0], nil
	}
	return "", fmt.Errorf("%s loaded, and none of the %d timers is known to be its own (%d have no driver link)", driver, len(ents), len(unowned))
}

// WatchdogReset reads the boot status of the one timer driver made, from sysfs and without opening it,
// which would start it: yes if it says the last reset was its own (WDIOF_CARDRESET), no if it can say
// and says not, and unknown if it can't say, or driver is empty or has no timer here. Only the armed
// timer (the self-test) or the recorded one (the trial report) is asked: on a board with two timers, a
// reset by one that can't report was read as no because the other could (A-2725).
func (p Paths) WatchdogReset(driver string) string {
	if driver == "" {
		return "unknown"
	}
	name, err := timerOf(p.SysWDT, driver)
	if err != nil {
		return "unknown"
	}
	b, err := os.ReadFile(filepath.Join(p.SysWDT, name, "bootstatus"))
	if err != nil {
		return "unknown"
	}
	n, err := strconv.ParseUint(strings.TrimSpace(string(b)), 0, 32)
	if err != nil {
		return "unknown"
	}
	const cardReset = 0x20
	if n&cardReset != 0 {
		return "yes"
	}
	if support, err := os.ReadFile(filepath.Join(p.SysWDT, name, "options")); err == nil {
		if m, err := strconv.ParseUint(strings.TrimSpace(string(support)), 0, 32); err == nil && m&cardReset != 0 {
			return "no"
		}
	}
	return "unknown"
}

// diskStates reads each whole disk's state from zpool list -vHP: the health column of its member rows
// (the tenth), ONLINE unless one of its members is something else. A member the pool names by a number
// has no disk to find and is not here.
func diskStates(out string) map[string]string {
	states := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 10 || !strings.HasPrefix(f[0], "/dev/") {
			continue
		}
		disk := strings.TrimRight(f[0], "0123456789")
		if strings.Contains(f[0], "nvme") || strings.Contains(f[0], "mmcblk") {
			disk = strings.TrimSuffix(disk, "p")
		}
		if st := f[9]; st != "ONLINE" && states[disk] == "" {
			states[disk] = st
		}
	}
	return states
}
