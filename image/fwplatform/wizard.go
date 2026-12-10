package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"flintwall.org/flintwall/internal/login"
)

// Port is a network port the wizard can offer.
type Port struct {
	Name, MAC, Driver string
	Link              bool
}

func listPorts() []Port {
	var ports []Port
	paths, _ := filepath.Glob("/sys/class/net/*")
	sort.Strings(paths)
	for _, p := range paths {
		if _, err := os.Stat(filepath.Join(p, "device")); err != nil {
			continue
		}
		mac, _ := os.ReadFile(filepath.Join(p, "address"))
		carrier, _ := os.ReadFile(filepath.Join(p, "carrier"))
		driver, _ := filepath.EvalSymlinks(filepath.Join(p, "device/driver"))
		ports = append(ports, Port{
			Name: filepath.Base(p), MAC: strings.TrimSpace(string(mac)),
			Driver: filepath.Base(driver), Link: strings.TrimSpace(string(carrier)) == "1",
		})
	}
	return ports
}

func listDisks() []DiskInfo { return readDisks("/sys/block") }

// Wizard asks the spec's questions on one console. It only builds an Answer: the install that
// follows is the same code an answer file runs, so a test of one covers the other.
type Wizard struct {
	In  *bufio.Reader
	Out io.Writer
	// Tools are outside the questions, so a test can run the questions alone.
	Disks    func() []DiskInfo
	MinBytes int64 // what the platform needs of a disk
	Ports    func() []Port
	Blink    func(name string)
	HidePass func(hide bool)
	HashPass func(pass string) (string, error)
}

func (w *Wizard) ask(prompt, def string) (string, error) {
	if def != "" {
		fmt.Fprintf(w.Out, "%s [%s]: ", prompt, def)
	} else {
		fmt.Fprintf(w.Out, "%s: ", prompt)
	}
	line, err := w.In.ReadString('\n')
	if err != nil {
		return "", err
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return def, nil
	}
	return line, nil
}

// askSecret reads a password as it was typed: only the line's end is cut, as the login and
// `fw-platform hash-password` cut it, so a password with spaces at either end is the one the
// login will be given.
func (w *Wizard) askSecret(prompt string) (string, error) {
	fmt.Fprintf(w.Out, "%s: ", prompt)
	line, err := w.In.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// retry asks until set accepts a value.
func (w *Wizard) retry(prompt, def string, set func(string) error) error {
	for {
		v, err := w.ask(prompt, def)
		if err != nil {
			return err
		}
		if err := set(v); err != nil {
			fmt.Fprintf(w.Out, "  %v\n", err)
			continue
		}
		return nil
	}
}

// Run walks the steps in 08-os-platform.md. A false return means the operator said no at the end.
func (w *Wizard) Run() (Answer, bool, error) {
	a := DefaultAnswer()
	a.Wipe = true
	fmt.Fprintln(w.Out, "\nFlintwall installer. Nothing is changed until the last question.")

	// Step 1: disks
	disks := w.Disks()
	fmt.Fprintf(w.Out, "\n%s\n", describeDisks(disks, w.MinBytes))
	a.ChosenAtConsole = true
	if err := w.retry("Install on (one disk, or two for a mirror)", "", func(v string) error {
		wanted := strings.Fields(v)
		if len(wanted) == 0 {
			return fmt.Errorf("name at least one disk")
		}
		if len(wanted) > 2 {
			return fmt.Errorf("one disk, or two different ones")
		}
		// An answer file's rules, less the one about kernel names, as these are on the screen now.
		resolved, err := ResolveDisks(wanted, disks, w.MinBytes, true)
		if err != nil {
			return err
		}
		a.Disks = resolved
		return nil
	}); err != nil {
		return a, false, err
	}

	// Step 2: consoles
	if err := w.retry("Serial console (such as ttyS0,115200n8, or none)", "ttyS0,115200n8", func(v string) error {
		if v == "none" {
			a.Serial = ""
			return nil
		}
		if !serialRe.MatchString(v) {
			return fmt.Errorf("that should look like ttyS0,115200n8")
		}
		a.Serial = v
		return nil
	}); err != nil {
		return a, false, err
	}
	if a.Serial == "" {
		a.Primary = "display"
	} else if err := w.retry("Boot menu on (serial or display)", "serial", func(v string) error {
		if v != "serial" && v != "display" {
			return fmt.Errorf("serial or display")
		}
		a.Primary = v
		return nil
	}); err != nil {
		return a, false, err
	}

	// The boot menu's wait (A-3052): -1 waits for a key for ever.
	if err := w.retry("Boot menu wait in seconds (0 to 600, or -1 to wait for a key for ever)", "5", func(v string) error {
		n, err := strconv.Atoi(v)
		if err != nil || n < -1 || n > 600 {
			return fmt.Errorf("a number of seconds from 0 to 600, or -1")
		}
		a.BootMenuTimeout = n
		return nil
	}); err != nil {
		return a, false, err
	}

	// Step 3: management port
	ports := w.Ports()
	fmt.Fprintln(w.Out, "\nNetwork ports:")
	for _, p := range ports {
		link := "no link"
		if p.Link {
			link = "link up"
		}
		fmt.Fprintf(w.Out, "  %-8s %s  %-8s %s\n", p.Name, p.MAC, p.Driver, link)
	}
	fmt.Fprintln(w.Out, "Type blink <port> to flash a port's light.")
	if err := w.retry("Management port (or none)", "", func(v string) error {
		if v == "none" {
			a.MgmtPort = ""
			return nil
		}
		if name, ok := strings.CutPrefix(v, "blink "); ok {
			w.Blink(strings.TrimSpace(name))
			return fmt.Errorf("flashed %s", strings.TrimSpace(name))
		}
		for _, p := range ports {
			if p.Name != v {
				continue
			}
			// The install records the port by its hardware address, which has to be a 6-byte one:
			// found out here, not by the check at the very end that loses every answer.
			mac := "mac:" + strings.ToLower(p.MAC)
			if !macRe.MatchString(mac) {
				return fmt.Errorf("%s has no 6-byte hardware address (%q), so the install can't find it again: choose another port", p.Name, p.MAC)
			}
			var same []string
			for _, o := range ports {
				if o.Name != p.Name && strings.EqualFold(o.MAC, p.MAC) {
					same = append(same, o.Name)
				}
			}
			if len(same) > 0 {
				fmt.Fprintf(w.Out, "  Note: %s has the same hardware address as %s, so the first of them by name is the one found at boot.\n", p.Name, strings.Join(same, ", "))
			}
			a.MgmtPort = mac
			return nil
		}
		return fmt.Errorf("%s wasn't found", v)
	}); err != nil {
		return a, false, err
	}

	// Step 4: management addresses
	if a.MgmtPort != "" {
		if err := w.networkQuestions(&a); err != nil {
			return a, false, err
		}
	}

	// Step 5: credentials
	if err := w.credentialQuestions(&a); err != nil {
		return a, false, err
	}

	if err := a.Validate(); err != nil {
		return a, false, err
	}

	// Step 6 is the install. This is the warning before wiping.
	fmt.Fprintf(w.Out, "\nThis ERASES everything on %s.\n", strings.Join(a.Disks, " and "))
	answer, err := w.ask("Type ERASE to go on, anything else to stop", "")
	if err != nil {
		return a, false, err
	}
	return a, answer == "ERASE", nil
}

func (w *Wizard) networkQuestions(a *Answer) error {
	if err := w.retry("IPv4 (an address such as 192.0.2.10/24, dhcp, or none)", "dhcp", func(v string) error {
		if v != "dhcp" && v != "none" {
			p, err := managementAddress(v, 4)
			if err != nil {
				return err
			}
			v = p.String()
		}
		a.MgmtIPv4 = v
		return nil
	}); err != nil {
		return err
	}
	if a.MgmtIPv4 != "dhcp" && a.MgmtIPv4 != "none" {
		if err := w.retry("IPv4 gateway (or none)", "none", func(v string) error {
			if v == "none" {
				a.MgmtGateway4 = ""
				return nil
			}
			gw, err := gatewayAddress(v, 4)
			if err != nil {
				return err
			}
			a.MgmtGateway4 = gw.String()
			return nil
		}); err != nil {
			return err
		}
	}
	if err := w.retry("IPv6 (an address such as 2001:db8::10/64, auto, dhcp, or none)", "auto", func(v string) error {
		// Both none leaves the port with no address to manage from: said now, not at the end
		if v == "none" && a.MgmtIPv4 == "none" {
			return fmt.Errorf("IPv4 is none, so IPv6 can't be none too: the management port would have no address")
		}
		if v != "auto" && v != "dhcp" && v != "none" {
			p, err := managementAddress(v, 6)
			if err != nil {
				return err
			}
			v = p.String()
		}
		a.MgmtIPv6 = v
		return nil
	}); err != nil {
		return err
	}
	if a.MgmtIPv6 != "auto" && a.MgmtIPv6 != "dhcp" && a.MgmtIPv6 != "none" {
		if err := w.retry("IPv6 gateway (or none)", "none", func(v string) error {
			if v == "none" {
				a.MgmtGateway6 = ""
				return nil
			}
			gw, err := gatewayAddress(v, 6)
			if err != nil {
				return err
			}
			a.MgmtGateway6 = gw.String()
			return nil
		}); err != nil {
			return err
		}
	}
	return w.retry("DNS servers (or none)", "none", func(v string) error {
		if v == "none" {
			a.DNS = nil
			return nil
		}
		t := *a
		t.DNS = strings.Fields(v)
		if err := t.validateNetwork(); err != nil {
			return err
		}
		a.DNS = t.DNS
		return nil
	})
}

func (w *Wizard) credentialQuestions(a *Answer) error {
	fmt.Fprintln(w.Out, "\nThere's no default login. Set a password, and an SSH key.")
	fmt.Fprintln(w.Out, "The key logs in over SSH as "+FirstUserName+", on the management port. Without one, nothing can log in yet.")
	if err := w.passwordQuestion(a); err != nil {
		return err
	}
	return w.retry("SSH public key (or none)", "none", func(v string) error {
		if v == "none" {
			return nil
		}
		if !validKey(v) {
			return fmt.Errorf("that isn't a single, whole OpenSSH public key: paste it again, and check nothing was cut off")
		}
		a.SSHKeys = []string{v}
		return nil
	})
}

// passwordQuestion always ends with a password, as a console takes nothing else (A-131).
func (w *Wizard) passwordQuestion(a *Answer) error {
	for {
		w.HidePass(true)
		pass, err := w.askSecret("Password")
		if err != nil {
			w.HidePass(false)
			return err
		}
		fmt.Fprintln(w.Out)
		if pass == "" {
			w.HidePass(false)
			fmt.Fprintln(w.Out, "  A password is required: a console takes nothing else.")
			continue
		}
		again, err := w.askSecret("Password again")
		w.HidePass(false)
		if err != nil {
			return err
		}
		fmt.Fprintln(w.Out)
		if pass != again {
			fmt.Fprintln(w.Out, "  They don't match.")
			continue
		}
		hash, err := w.HashPass(pass)
		if err != nil {
			return err
		}
		a.PasswordHash = hash
		return nil
	}
}

func hashPassword(pass string) (string, error) {
	h, err := login.HashPassword([]byte(pass))
	if err != nil {
		return "", fmt.Errorf("hashing the password: %w", err)
	}
	return string(h), nil
}

func hideInput(hide bool) {
	mode := "echo"
	if hide {
		mode = "-echo"
	}
	cmd := exec.Command("stty", mode)
	cmd.Stdin = os.Stdin
	if err := cmd.Run(); err != nil && hide {
		// Said, not ignored: a password that shows as it is typed is not what the operator expects
		fmt.Fprintln(os.Stdout, "\n  Note: this terminal can't hide what is typed, so the password will show.")
	}
}

func blinkPort(name string) {
	_ = exec.Command("ethtool", "-p", name, "5").Run()
}
