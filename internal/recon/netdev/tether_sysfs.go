package netdev

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/iphone"
	"flintwall.org/flintwall/internal/schema/iface"
)

// sysRoot is where sysfs is; tests point it at a tree of their own.
var sysRoot = "/sys"

func sysRead(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// readUSB reads a link's USB identity, or nil for a link no tether driver has (A-3081). The link's device
// is the USB interface; its parent is the USB device, whose sysfs name is its port path.
func readUSB(name string) *USBInfo {
	dev := filepath.Join(sysRoot, "class", "net", name, "device")
	drv, err := filepath.EvalSymlinks(filepath.Join(dev, "driver"))
	if err != nil || !tetherDrivers[filepath.Base(drv)] {
		return nil
	}
	intf, err := filepath.EvalSymlinks(dev)
	if err != nil {
		return nil
	}
	usb := filepath.Dir(intf)
	u := &USBInfo{Driver: filepath.Base(drv), Port: filepath.Base(usb),
		Vendor: sysRead(filepath.Join(usb, "idVendor")), Product: sysRead(filepath.Join(usb, "idProduct")),
		Serial: sysRead(filepath.Join(usb, "serial")), Manufacturer: sysRead(filepath.Join(usb, "manufacturer")),
		ProductName: sysRead(filepath.Join(usb, "product")), Speed: sysRead(filepath.Join(usb, "speed"))}
	u.Configuration, _ = strconv.Atoi(sysRead(filepath.Join(usb, "bConfigurationValue")))
	u.Bus, _ = strconv.Atoi(sysRead(filepath.Join(usb, "busnum")))
	u.Dev, _ = strconv.Atoi(sysRead(filepath.Join(usb, "devnum")))
	if u.Driver == "cdc_ncm" {
		u.NCM = map[string]string{}
		fs, _ := os.ReadDir(filepath.Join(sysRoot, "class", "net", name, "cdc_ncm"))
		for _, f := range fs {
			u.NCM[f.Name()] = sysRead(filepath.Join(sysRoot, "class", "net", name, "cdc_ncm", f.Name()))
		}
	}
	return u
}

// readUSBDevices lists the USB devices with a configuration that has a tether function (A-3082).
func readUSBDevices() []USBDevice {
	ds, _ := filepath.Glob(filepath.Join(sysRoot, "bus", "usb", "devices", "*", "descriptors"))
	var out []USBDevice
	for _, p := range ds {
		dir := filepath.Dir(p)
		port := filepath.Base(dir)
		if strings.Contains(port, ":") || strings.HasPrefix(port, "usb") {
			continue // an interface, or a root hub
		}
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		fns := parseFunctions(b)
		any := false
		for _, ps := range fns {
			any = any || len(ps) > 0
		}
		if !any {
			continue
		}
		d := USBDevice{Port: port, Vendor: sysRead(filepath.Join(dir, "idVendor")), Product: sysRead(filepath.Join(dir, "idProduct")),
			Serial: sysRead(filepath.Join(dir, "serial")), Functions: fns}
		d.Configuration, _ = strconv.Atoi(sysRead(filepath.Join(dir, "bConfigurationValue")))
		out = append(out, d)
	}
	return out
}

// setUSBConfiguration selects a USB device's configuration, as a USB multiplexing daemon does for an
// iPhone (A-3082).
func setUSBConfiguration(port string, c int) error {
	return os.WriteFile(filepath.Join(sysRoot, "bus", "usb", "devices", port, "bConfigurationValue"), []byte(strconv.Itoa(c)), 0)
}

// writeNCM writes one cdc_ncm knob.
func writeNCM(name, file, value string) error {
	return os.WriteFile(filepath.Join(sysRoot, "class", "net", name, "cdc_ncm", file), []byte(value), 0)
}

// UnclaimedTether says whether a link is a USB tether device that no enabled tether row of the running
// config has the name of. A claimed phone is named back to its row, so a phone under any other name is
// one no row has, and whatever acts on an interface by name, a DHCP client row for an absent eth9, must
// not take it for its own. With no running config known it is taken as unclaimed.
func (k *Kernel) UnclaimedTether(name string) bool {
	if readUSB(name) == nil {
		return false
	}
	if k == nil || k.RunningConfig == nil {
		return true
	}
	cfg := k.RunningConfig()
	if cfg == nil {
		return true
	}
	for _, r := range cfg.Rows(iface.USBTether.Path) {
		if r.Get("name").Str() == name && !r.Get("disabled").Bool() {
			return false
		}
	}
	return true
}

// noteTetherRows keeps the tether rows the last pass wanted, for the watcher, which runs outside the pass.
// noteRowPorts keeps the ports the running config has an ethernet row for (A-5482).
func (k *Kernel) noteRowPorts(links []LinkSpec) {
	if k == nil {
		return
	}
	ports := map[string]bool{}
	for _, l := range links {
		if l.Kind == "ethernet" && l.Path == iface.Ethernet.Path {
			ports[l.Name] = true
		}
	}
	k.tetherMu.Lock()
	k.rowPorts = ports
	k.tetherMu.Unlock()
}

// hasPortRow says whether the running config has an ethernet row for the port called name.
func (k *Kernel) hasPortRow(name string) bool {
	k.tetherMu.Lock()
	defer k.tetherMu.Unlock()
	return k.rowPorts[name]
}

func (k *Kernel) noteTetherRows(links []LinkSpec) {
	if k == nil {
		return
	}
	var rows []LinkSpec
	for _, l := range links {
		if l.Tether != nil && l.Up {
			rows = append(rows, l)
		}
	}
	k.tetherMu.Lock()
	k.tetherRows = rows
	k.tetherMu.Unlock()
}

// WatchIPhones asks after the iPhones the tether rows have, and stops the pairing service when none needs
// it, every few seconds, outside the engine's pass: a slow tool or a pairing waiting for its tap holds
// nothing else up.
func (k *Kernel) WatchIPhones(ctx context.Context) {
	if k == nil || k.iphone == nil {
		return
	}
	k.iphone.Watch(ctx, 5*time.Second, func() []iphone.Target { return k.watchTargets(k.iphoneTargets) })
}

// watchTargets is what the watcher is given: the phones read now, or, when the read of the links
// failed, the ones it was given last. A failed read is not "no phones": taken as that, every kept
// answer was forgotten and the pairing service stopped under a phone (A-4004).
func (k *Kernel) watchTargets(read func() ([]iphone.Target, error)) []iphone.Target {
	got, err := read()
	k.tetherMu.Lock()
	defer k.tetherMu.Unlock()
	if err != nil {
		return append([]iphone.Target(nil), k.lastTargets...)
	}
	k.lastTargets = got
	return got
}
