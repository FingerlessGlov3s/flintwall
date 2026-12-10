//go:build linux

package usbphone

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestEmulatedPhones is the emulator's own check, on a lab VM as root (USBPHONE_LAB=1): each kind is
// bound by its kernel driver, gets the MAC it was given, and carries IPv4 and IPv6 both ways; the
// iPhone-style device binds only once its network configuration is selected, which is the control
// for the configuration switch.
func TestEmulatedPhones(t *testing.T) {
	if os.Getenv("USBPHONE_LAB") == "" {
		t.Skip("lab only: USBPHONE_LAB=1, as root on a VM with vhci_hcd")
	}
	for _, m := range []string{"usbnet", "cdc_ether", "rndis_host", "cdc_ncm", "ipheth"} {
		run(t, "modprobe", m)
	}
	for i, c := range []struct {
		kind   Kind
		driver string
	}{{RNDIS, "rndis_host"}, {NCM, "cdc_ncm"}, {IPhone, "ipheth"}} {
		t.Run(string(c.kind), func(t *testing.T) {
			ns := fmt.Sprintf("uph%d", i)
			run(t, "ip", "netns", "add", ns)
			t.Cleanup(func() { exec.Command("ip", "netns", "del", ns).Run() })
			mac := []byte{0x02, 0x00, 0x5e, 0x10, 0x00, byte(i + 1)}
			vendor := uint16(0x1d6b)
			if c.kind == IPhone {
				vendor = 0x05ac
			}
			p, err := New(Config{Kind: c.kind, Vendor: vendor, Product: 0x0104 + uint16(i), Serial: "SER" + string(c.kind), Manufacturer: "Lab", ProductName: "Phone", HostMAC: mac}, "uphtap"+fmt.Sprint(i))
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			run(t, "ip", "link", "set", p.Tap, "netns", ns)
			if err := p.Plug(nil); err != nil {
				t.Fatal(err)
			}
			want := strings.ToLower(fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]))
			name := ""
			if c.kind == IPhone {
				// The control: the first configuration has no network function.
				time.Sleep(3 * time.Second)
				if n := findNetdev(want); n != "" {
					t.Fatalf("an iPhone-style device in its first configuration made %s", n)
				}
				dev := findUSB(t, "05ac")
				if err := os.WriteFile(filepath.Join(dev, "bConfigurationValue"), []byte("4"), 0); err != nil {
					t.Fatal(err)
				}
			}
			for end := time.Now().Add(15 * time.Second); time.Now().Before(end) && name == ""; time.Sleep(200 * time.Millisecond) {
				name = findNetdev(want)
			}
			if name == "" {
				t.Fatalf("no netdev with %s; requests %v", want, p.Requests())
			}
			drv, _ := filepath.EvalSymlinks("/sys/class/net/" + name + "/device/driver")
			if filepath.Base(drv) != c.driver {
				t.Fatalf("%s is bound by %s, wanted %s", name, filepath.Base(drv), c.driver)
			}
			t.Logf("%s: %s by %s, requests %v", c.kind, name, c.driver, p.Requests())
			host := ns + "h"
			run(t, "ip", "netns", "add", host)
			t.Cleanup(func() { exec.Command("ip", "netns", "del", host).Run() })
			run(t, "ip", "link", "set", name, "netns", host)
			run(t, "ip", "-n", host, "link", "set", name, "name", "tether0", "up")
			run(t, "ip", "-n", host, "addr", "add", "192.0.2.2/24", "dev", "tether0")
			run(t, "ip", "-n", host, "addr", "add", "2001:db8:77::2/64", "dev", "tether0", "nodad")
			run(t, "ip", "-n", ns, "link", "set", p.Tap, "up")
			run(t, "ip", "-n", ns, "addr", "add", "192.0.2.1/24", "dev", p.Tap)
			run(t, "ip", "-n", ns, "addr", "add", "2001:db8:77::1/64", "dev", p.Tap, "nodad")
			for _, a := range []string{"192.0.2.1", "2001:db8:77::1"} {
				ok := false
				for end := time.Now().Add(15 * time.Second); time.Now().Before(end) && !ok; {
					ok = exec.Command("ip", "netns", "exec", host, "ping", "-c1", "-W1", a).Run() == nil
				}
				if !ok {
					out, _ := exec.Command("ip", "-n", host, "-s", "link", "show", "tether0").CombinedOutput()
					t.Fatalf("no ping to %s through the %s device:\n%s\nrequests %v", a, c.kind, out, p.Requests())
				}
			}
			if err := p.Unplug(); err != nil {
				t.Fatal(err)
			}
			time.Sleep(time.Second)
			if out, _ := exec.Command("ip", "-n", host, "link", "show", "tether0").CombinedOutput(); !strings.Contains(string(out), "does not exist") {
				t.Fatalf("after the unplug tether0 is still there:\n%s", out)
			}
		})
	}
}

func run(t *testing.T, a ...string) {
	t.Helper()
	if out, err := exec.Command(a[0], a[1:]...).CombinedOutput(); err != nil {
		t.Fatalf("%v: %v\n%s", a, err, out)
	}
}

// findNetdev is the netdev with this address, in this namespace.
func findNetdev(mac string) string {
	ms, _ := filepath.Glob("/sys/class/net/*/address")
	for _, m := range ms {
		if b, _ := os.ReadFile(m); strings.TrimSpace(string(b)) == mac {
			return filepath.Base(filepath.Dir(m))
		}
	}
	return ""
}

func findUSB(t *testing.T, vendor string) string {
	t.Helper()
	ds, _ := filepath.Glob("/sys/bus/usb/devices/*/idVendor")
	for _, d := range ds {
		if b, _ := os.ReadFile(d); strings.TrimSpace(string(b)) == vendor {
			return filepath.Dir(d)
		}
	}
	t.Fatalf("no USB device of vendor %s", vendor)
	return ""
}
