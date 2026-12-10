package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"flintwall.org/flintwall/internal/login"
)

// Answer is one install, from an answer file or from the wizard. ParseAnswer and Validate are
// the only way to fill it from outside, so everything after them can trust what's here.
type Answer struct {
	Action string   // install, dry-run or beside
	Wipe   bool     // the operator's yes, in writing
	Disks  []string // one, or two for a mirror: serial:<serial>, or a kernel name, until Preflight resolves them
	// Someone at the wizard chose from the list on this boot, so a kernel name can't have moved since.
	// An answer file can't set this.
	ChosenAtConsole bool
	Hostname        string

	// Installing beside another system, to prove a board before wiping it. No disk is partitioned,
	// and the firmware's boot order isn't changed.
	BesidePool string // a partition holding nothing that matters, such as swap: serial:<serial>:<n>, or a kernel name, until Preflight resolves it
	BesideESP  string // an existing EFI partition, which keeps what's on it, named the same way

	Serial          string // ttyS0,115200n8, or empty for none
	Display         bool
	Primary         string // serial or display: which console gets the boot menu
	BootMenuTimeout int

	MgmtPort     string // mac:<address>, name:<interface>, or empty for no management port
	MgmtIPv4     string // dhcp, none, or an address with a prefix length
	MgmtGateway4 string
	MgmtIPv6     string // auto, dhcp, none, or an address with a prefix length
	MgmtGateway6 string
	DNS          []string

	// The kernel's module lock and what is loaded before it (A-2745): the defaults for a production box, and
	// a lab box's whole first config can come from its answer. Left out of net.conf at the defaults.
	ModuleLock     string // yes or no
	PreloadModules string // in-use or all

	SSHKeys      []string
	PasswordHash string

	InstallerSSH      bool
	InstallerWatchdog bool
	OnFailure         string // stop or reboot
	OnSuccess         string // reboot or poweroff
	HoldSeconds       int    // dry-run: how long to stay up before rebooting
}

// DefaultAnswer has the catalogue's defaults, for anything a file leaves out.
func DefaultAnswer() Answer {
	return Answer{
		Action: "install", Hostname: "flintwall", Serial: "ttyS0,115200n8", Display: true, Primary: "serial",
		BootMenuTimeout: 5, MgmtIPv4: "none", MgmtIPv6: "none", ModuleLock: "yes", PreloadModules: "in-use",
		OnFailure: "stop", OnSuccess: "reboot", HoldSeconds: 600,
	}
}

// ParseAnswer reads key=value lines. An unknown key, a repeated key or a bad value stops the
// install before anything is touched. A typo that was ignored might otherwise wipe the wrong
// disk, or leave a box nobody can reach.
func ParseAnswer(r io.Reader) (Answer, error) {
	a := DefaultAnswer()
	seen := map[string]bool{}
	sawVersion := false
	s := bufio.NewScanner(r)
	s.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	n := 0
	for s.Scan() {
		n++
		line := strings.TrimSpace(s.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return a, fmt.Errorf("line %d: expected key=value", n)
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if key != "admin-ssh-key" {
			if seen[key] {
				return a, fmt.Errorf("line %d: %s is set twice", n, key)
			}
			seen[key] = true
		}
		var err error
		switch key {
		case "answer-version":
			if value != "1" {
				err = fmt.Errorf("this installer reads version 1, not %q", value)
			}
			sawVersion = true
		case "action":
			a.Action = value
		case "wipe":
			a.Wipe, err = parseYesNo(value)
		case "disks":
			a.Disks = strings.Fields(value)
		case "beside-pool":
			a.BesidePool = value
		case "beside-esp":
			a.BesideESP = value
		case "hostname":
			a.Hostname = value
		case "serial":
			if value == "none" {
				value = ""
			}
			a.Serial = value
		case "display":
			a.Display, err = parseYesNo(value)
		case "primary":
			a.Primary = value
		case "boot-menu-timeout":
			a.BootMenuTimeout, err = strconv.Atoi(value)
		case "mgmt-port":
			if value == "none" {
				value = ""
			}
			a.MgmtPort = value
		case "mgmt-ipv4":
			a.MgmtIPv4 = value
		case "mgmt-gateway4":
			a.MgmtGateway4 = value
		case "mgmt-ipv6":
			a.MgmtIPv6 = value
		case "mgmt-gateway6":
			a.MgmtGateway6 = value
		case "dns":
			a.DNS = strings.Fields(value)
		case "module-lock":
			if value != "yes" && value != "no" {
				err = fmt.Errorf("%q is not yes or no", value)
			}
			a.ModuleLock = value
		case "preload-modules":
			if value != "in-use" && value != "all" {
				err = fmt.Errorf("%q is not in-use or all", value)
			}
			a.PreloadModules = value
		case "admin-ssh-key":
			a.SSHKeys = append(a.SSHKeys, value)
		case "admin-password-hash":
			a.PasswordHash = value
		case "installer-ssh":
			a.InstallerSSH, err = parseYesNo(value)
		case "installer-watchdog":
			a.InstallerWatchdog, err = parseYesNo(value)
		case "on-failure":
			a.OnFailure = value
		case "on-success":
			a.OnSuccess = value
		case "hold-seconds":
			a.HoldSeconds, err = strconv.Atoi(value)
		default:
			err = errors.New("unknown setting")
		}
		if err != nil {
			return a, fmt.Errorf("line %d: %s: %w", n, key, err)
		}
	}
	if err := s.Err(); err != nil {
		return a, err
	}
	if !sawVersion {
		return a, errors.New("answer-version=1 is required")
	}
	return a, a.Validate()
}

func parseYesNo(v string) (bool, error) {
	switch v {
	case "yes":
		return true, nil
	case "no":
		return false, nil
	}
	return false, fmt.Errorf("%q is not yes or no", v)
}

var (
	diskRe    = regexp.MustCompile(`^/dev/(sd[a-z]+|vd[a-z]+|xvd[a-z]+|nvme[0-9]+n[0-9]+|mmcblk[0-9]+)$`)
	serialTok = regexp.MustCompile(`^serial:[!-~]{1,128}$`)
	// serial:<serial>:<n>. The number is always last, so a serial with a colon in it still parses.
	serialPartTok = regexp.MustCompile(`^serial:([!-~]{1,128}):([1-9][0-9]{0,2})$`)
	partRe        = regexp.MustCompile(`^/dev/((sd[a-z]+|vd[a-z]+|xvd[a-z]+)[0-9]+|nvme[0-9]+n[0-9]+p[0-9]+|mmcblk[0-9]+p[0-9]+)$`)
	hostRe        = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	serialRe      = regexp.MustCompile(`^(ttyS[0-9]+|ttyUSB[0-9]+|ttyACM[0-9]+),(9600|19200|38400|57600|115200)([neo][78]r?)?$`)
	macRe         = regexp.MustCompile(`^mac:([0-9a-f]{2}:){5}[0-9a-f]{2}$`)
	ifaceRe       = regexp.MustCompile(`^name:[a-zA-Z0-9_.-]{1,15}$`)
	keyRe         = regexp.MustCompile(`^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com) [A-Za-z0-9+/]+={0,2}( [ -~]*)?$`)
)

// Validate checks every field, and puts addresses into their one stored form (D-76).
func (a *Answer) Validate() error {
	switch a.Action {
	case "install":
		if !a.Wipe {
			return errors.New("wipe=yes is required: an install erases every disk in disks=")
		}
	case "dry-run":
	case "beside":
		for _, p := range []string{a.BesidePool, a.BesideESP} {
			if !partRe.MatchString(p) && !serialPartTok.MatchString(p) {
				return errors.New("action=beside needs beside-pool= and beside-esp=, each a partition: serial:<serial>:<number>, or a kernel name such as /dev/sda2 when there's one fixed disk")
			}
		}
		if a.BesidePool == a.BesideESP {
			return errors.New("beside-pool and beside-esp are the same partition")
		}
		if a.Wipe || len(a.Disks) != 0 {
			return errors.New("action=beside wipes no disk, so wipe= and disks= don't belong")
		}
	default:
		return fmt.Errorf("action must be install, dry-run or beside, not %q", a.Action)
	}
	if a.Action != "beside" {
		if a.BesidePool != "" || a.BesideESP != "" {
			return errors.New("beside-pool and beside-esp are for action=beside")
		}
		switch len(a.Disks) {
		case 0:
			return errors.New("disks= is required: nothing is ever chosen by guessing")
		case 1:
		case 2:
			if a.Disks[0] == a.Disks[1] {
				return errors.New("a mirror needs two different disks")
			}
		default:
			return errors.New("disks= takes one disk, or two for a mirror")
		}
		for _, d := range a.Disks {
			if !diskRe.MatchString(d) && !serialTok.MatchString(d) {
				return fmt.Errorf("%q is not serial:<serial>, or a whole disk such as /dev/sda, /dev/nvme0n1 or /dev/mmcblk0", d)
			}
		}
	}
	if !hostRe.MatchString(a.Hostname) {
		return fmt.Errorf("hostname %q is not a DNS label", a.Hostname)
	}
	if err := a.validateConsoles(); err != nil {
		return err
	}
	if err := a.validateNetwork(); err != nil {
		return err
	}
	seenKeys := map[string]bool{}
	for _, k := range a.SSHKeys {
		if !validKey(k) {
			return errors.New("admin-ssh-key is not a single OpenSSH public key that the core will take: check it was not cut short or changed when it was copied")
		}
		// The core keeps a key once, by its type and key, whatever its comment: a second row for it refuses the
		// whole first config on every boot, and the box has no user.
		c := canonicalKey(k)
		if seenKeys[c] {
			return errors.New("admin-ssh-key lists the same key twice (the comment does not make them different): give each key once")
		}
		seenKeys[c] = true
	}
	if a.PasswordHash != "" && !login.ValidHash(a.PasswordHash) {
		// A-460: the hash is argon2id, which hash-password makes.
		return errors.New("admin-password-hash must be an argon2id hash, which `fw-platform hash-password` makes from a password read on standard input")
	}
	// A-131: the consoles take only a password (D-77), so a box with only a key has no console login,
	// which is the one way back when the network is wrong. A key is as well as, never instead of.
	if a.PasswordHash == "" {
		return errors.New("admin-password-hash is required, with admin-ssh-key as well if wanted: a console takes only a password, and there is no default credential")
	}
	if a.InstallerSSH {
		if len(a.SSHKeys) == 0 {
			return errors.New("installer-ssh=yes needs admin-ssh-key")
		}
		if a.MgmtPort == "" {
			return errors.New("installer-ssh=yes needs a management port")
		}
	}
	if a.OnFailure != "stop" && a.OnFailure != "reboot" {
		return fmt.Errorf("on-failure must be stop or reboot, not %q", a.OnFailure)
	}
	if a.OnSuccess != "reboot" && a.OnSuccess != "poweroff" {
		return fmt.Errorf("on-success must be reboot or poweroff, not %q", a.OnSuccess)
	}
	if a.HoldSeconds < 0 {
		return errors.New("hold-seconds can't be negative")
	}
	return nil
}

// validateConsoles checks the consoles alone, which is all `fw-platform console` changes.
func (a *Answer) validateConsoles() error {
	if a.Serial != "" && !serialRe.MatchString(a.Serial) {
		return fmt.Errorf("serial %q should look like ttyS0,115200n8", a.Serial)
	}
	if a.Serial == "" && !a.Display {
		return errors.New("serial and display are both off, which leaves no local console")
	}
	switch a.Primary {
	case "serial":
		if a.Serial == "" {
			a.Primary = "display"
		}
	case "display":
		if !a.Display {
			return errors.New("primary=display, but display=no")
		}
	default:
		return fmt.Errorf("primary must be serial or display, not %q", a.Primary)
	}
	// The core's /system/console takes -1 (wait for a key for ever, A-3052) and 0 to 600: a wait it refuses
	// makes the first config it refuses.
	if a.BootMenuTimeout < -1 || a.BootMenuTimeout > 600 {
		return errors.New("boot-menu-timeout is out of range: 0 to 600 seconds, or -1 to wait for a key for ever")
	}
	return nil
}

func (a *Answer) validateNetwork() error {
	if a.MgmtPort == "" {
		if a.MgmtIPv4 != "none" || a.MgmtIPv6 != "none" {
			return errors.New("a management address needs mgmt-port")
		}
		return nil
	}
	if strings.HasPrefix(strings.ToLower(a.MgmtPort), "mac:") {
		a.MgmtPort = strings.ToLower(a.MgmtPort)
	}
	if !macRe.MatchString(a.MgmtPort) && !ifaceRe.MatchString(a.MgmtPort) {
		return fmt.Errorf("mgmt-port %q should be mac:<address> or name:<interface>", a.MgmtPort)
	}
	if a.MgmtIPv4 == "none" && a.MgmtIPv6 == "none" {
		return errors.New("mgmt-port is set, but mgmt-ipv4 and mgmt-ipv6 are both none")
	}
	var net4, net6 netip.Prefix
	var err error
	switch a.MgmtIPv4 {
	case "dhcp", "none":
	default:
		if net4, err = managementAddress(a.MgmtIPv4, 4); err != nil {
			return fmt.Errorf("mgmt-ipv4: %w", err)
		}
		a.MgmtIPv4 = net4.String()
	}
	switch a.MgmtIPv6 {
	case "auto", "dhcp", "none":
	default:
		if net6, err = managementAddress(a.MgmtIPv6, 6); err != nil {
			return fmt.Errorf("mgmt-ipv6: %w", err)
		}
		a.MgmtIPv6 = net6.String()
	}
	if a.MgmtGateway4 != "" {
		if !net4.IsValid() {
			return errors.New("mgmt-gateway4 needs a static mgmt-ipv4")
		}
		gw, err := gatewayAddress(a.MgmtGateway4, 4)
		if err != nil {
			return fmt.Errorf("mgmt-gateway4: %w", err)
		}
		if !net4.Masked().Contains(gw) || gw == net4.Addr() {
			return fmt.Errorf("mgmt-gateway4 %s isn't a neighbour in %s", gw, net4)
		}
		a.MgmtGateway4 = gw.String()
	}
	if a.MgmtGateway6 != "" {
		if !net6.IsValid() {
			return errors.New("mgmt-gateway6 needs a static mgmt-ipv6")
		}
		gw, err := gatewayAddress(a.MgmtGateway6, 6)
		if err != nil {
			return fmt.Errorf("mgmt-gateway6: %w", err)
		}
		if !gw.IsLinkLocalUnicast() && (!net6.Masked().Contains(gw) || gw == net6.Addr()) {
			return fmt.Errorf("mgmt-gateway6 %s must be link-local, or a neighbour in %s", gw, net6)
		}
		a.MgmtGateway6 = gw.String()
	}
	for i, d := range a.DNS {
		addr, err := netip.ParseAddr(d)
		if err != nil {
			return fmt.Errorf("dns: %w", err)
		}
		if addr.Zone() != "" {
			return fmt.Errorf("dns: a zone isn't allowed in %q", d)
		}
		if addr.Is4In6() {
			return fmt.Errorf("dns: %q is an IPv4-mapped address: write it as IPv4", d)
		}
		a.DNS[i] = addr.String()
	}
	return nil
}

// managementAddress checks a static address and prefix. A management address must be one a
// neighbour can reach, so a network, broadcast, mapped, link-local or multicast address is
// refused here rather than found out about after the reboot.
func managementAddress(s string, family int) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return p, fmt.Errorf("%q is not an address with a prefix length: %w", s, err)
	}
	addr := p.Addr()
	if addr.Is4In6() {
		return p, fmt.Errorf("%q is an IPv4-mapped address: write it as IPv4, in mgmt-ipv4", s)
	}
	if family == 4 && !addr.Is4() {
		return p, fmt.Errorf("%q is not IPv4", s)
	}
	if family == 6 && !addr.Is6() {
		return p, fmt.Errorf("%q is not IPv6", s)
	}
	if addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() || addr.IsLinkLocalUnicast() {
		return p, fmt.Errorf("%s can't be a management address", addr)
	}
	if p.Bits() == 0 {
		return p, fmt.Errorf("prefix length 0 in %q", s)
	}
	if family == 4 && p.Bits() < 31 {
		if addr == p.Masked().Addr() {
			return p, fmt.Errorf("%s is the network address of %s", addr, p)
		}
		if addr == broadcast4(p) {
			return p, fmt.Errorf("%s is the broadcast address of %s", addr, p)
		}
	}
	return p, nil
}

func gatewayAddress(s string, family int) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return a, fmt.Errorf("%q is not an address: %w", s, err)
	}
	if a.Zone() != "" {
		return a, fmt.Errorf("a zone isn't allowed in %q: the management port is the zone", s)
	}
	if a.Is4In6() {
		return a, fmt.Errorf("%q is an IPv4-mapped address", s)
	}
	if (family == 4) != a.Is4() {
		return a, fmt.Errorf("%q is the wrong address family", s)
	}
	if a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() {
		return a, fmt.Errorf("%s can't be a gateway", a)
	}
	return a, nil
}

func broadcast4(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	host := uint32(0xffffffff) >> p.Bits()
	b[0] |= byte(host >> 24)
	b[1] |= byte(host >> 16)
	b[2] |= byte(host >> 8)
	b[3] |= byte(host)
	return netip.AddrFrom4(b)
}

// NetConf is the file the boot's management setup reads. It's plain values, read line by line
// and never run, so nothing from an answer file can reach a shell.
func (a *Answer) NetConf() string {
	var b strings.Builder
	w := func(k, v string) { fmt.Fprintf(&b, "%s=%s\n", k, v) }
	w("MGMT_PORT", a.MgmtPort)
	w("MGMT_IPV4", a.MgmtIPv4)
	w("MGMT_GATEWAY4", a.MgmtGateway4)
	w("MGMT_IPV6", a.MgmtIPv6)
	w("MGMT_GATEWAY6", a.MgmtGateway6)
	w("DNS", strings.Join(a.DNS, " "))
	// Only what differs from the defaults, so an install that says nothing writes the file it always did.
	if a.ModuleLock == "no" {
		w("MODULE_LOCK", "no")
	}
	if a.PreloadModules == "all" {
		w("PRELOAD_MODULES", "all")
	}
	return b.String()
}

// validKey is a key by its shape, and as the core reads it: the first config is refused as a
// whole, on every boot, if one key in it does not decode or names another type than the one it holds, and
// a box with no first config has no user.
func canonicalKey(k string) string {
	pk, err := login.ParsePublicKey(k)
	if err != nil {
		return k
	}
	return pk.Line()
}

func validKey(k string) bool {
	if !keyRe.MatchString(k) {
		return false
	}
	_, err := login.ParsePublicKey(k)
	return err == nil
}
