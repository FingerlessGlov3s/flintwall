package netdev

import (
	"os"
	"path/filepath"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// fakeUSBLink makes a sysfs tree under root with a network link of that name on a USB device, driven by driver.
func fakeUSBLink(t *testing.T, root, name, driver string) {
	t.Helper()
	intf := filepath.Join(root, "devices", "2-1", "2-1:1.0")
	for _, d := range []string{intf, filepath.Join(root, "drivers", driver), filepath.Join(root, "class", "net", name)} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(root, "drivers", driver), filepath.Join(intf, "driver")); err != nil && !os.IsExist(err) {
		t.Fatal(err)
	}
	if err := os.Symlink(intf, filepath.Join(root, "class", "net", name, "device")); err != nil {
		t.Fatal(err)
	}
}

// A USB tether link under a name no enabled tether row has is unclaimed; the row's own name,
// an ordinary port and a disabled row are the controls.
func TestUnclaimedTetherIsAPhoneNoEnabledRowHas(t *testing.T) {
	root := t.TempDir()
	old := sysRoot
	sysRoot = root
	t.Cleanup(func() { sysRoot = old })
	fakeUSBLink(t, root, "eth9", "cdc_ncm")
	fakeUSBLink(t, root, "tether0", "cdc_ncm")
	fakeUSBLink(t, root, "tether1", "cdc_ncm")
	if err := os.MkdirAll(filepath.Join(root, "class", "net", "eth0"), 0o755); err != nil { // a port: no device link
		t.Fatal(err)
	}
	cfg := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		b.Put("/interface/usb-tether", row(t, o["/interface/usb-tether"], "01J0000000000000000000T00A", map[string]any{"name": "tether0"}))
		b.Put("/interface/usb-tether", row(t, o["/interface/usb-tether"], "01J0000000000000000000T00B", map[string]any{"name": "tether1", "disabled": true}))
	}).Config
	k := &Kernel{RunningConfig: func() *schema.Config { return cfg }}
	for _, c := range []struct {
		name string
		want bool
	}{{"eth9", true}, {"tether0", false}, {"tether1", true}, {"eth0", false}, {"nothere", false}} {
		if got := k.UnclaimedTether(c.name); got != c.want {
			t.Errorf("%s: unclaimed %v, want %v", c.name, got, c.want)
		}
	}
	if !(&Kernel{}).UnclaimedTether("eth9") {
		t.Error("with no running config known, a phone is unclaimed")
	}
}
