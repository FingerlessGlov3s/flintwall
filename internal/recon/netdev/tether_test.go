package netdev

import (
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/iface"
)

// tetherDesired is the link layer's desired state for tether rows, each a map of its fields.
func tetherDesired(t *testing.T, rows ...map[string]any) LinksDesired {
	t.Helper()
	e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		for i, f := range rows {
			b.Put(iface.USBTether.Path, row(t, o[iface.USBTether.Path], "01J0000000000000000000T00"+string(rune('A'+i)), f))
		}
	})
	d, err := (&Links{}).Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	return d.(LinksDesired)
}

func phoneLink(name, driver, port, serial string, idx int) LinkInfo {
	return LinkInfo{Index: idx, Name: name, Kind: "ethernet", MAC: "02:00:5e:00:00:0" + string(rune('0'+idx)), PermMAC: "02:00:5e:00:00:0" + string(rune('0'+idx)), MTU: 1500,
		USB: &USBInfo{Driver: driver, Vendor: "18d1", Product: "4ee3", Serial: serial, Port: port}}
}

func phonesActual(ls ...LinkInfo) *LinksActual {
	a := &LinksActual{Links: map[string]LinkInfo{}, Eth: map[string]EthInfo{}, Owned: map[string]OwnedLink{}, Ports: map[string]string{}, Members: map[string]string{}, FDB: map[string][]string{}}
	for _, l := range ls {
		a.Links[l.Name] = l
	}
	return a
}

func opsFor(ops []string, obj string) []string {
	var out []string
	for _, o := range ops {
		if strings.Contains(o, obj) {
			out = append(out, o)
		}
	}
	return out
}

func planStrings(d LinksDesired, a *LinksActual) []string {
	var out []string
	for _, op := range planLinks(&d, d.Links, a) {
		out = append(out, op.Kind+" "+op.Object+": "+op.Detail)
	}
	return out
}

// A standby row with "any phone" claims a phone that appears under a kernel name of its own, renames it
// and raises it; the plan for a phone no row matches touches nothing (A-3079, A-3081).
func TestTetherIsClaimedRenamedAndRaised(t *testing.T) {
	d := tetherDesired(t, map[string]any{"name": "tether0"})
	got := planStrings(d, phonesActual(phoneLink("usb3", "rndis_host", "2-1", "A1", 3)))
	if len(opsFor(got, "tether0")) == 0 || !slices.ContainsFunc(got, func(s string) bool { return strings.Contains(s, "name usb3 to tether0") }) ||
		!slices.ContainsFunc(got, func(s string) bool { return strings.Contains(s, "up false to true") }) {
		t.Fatalf("the phone isn't renamed and raised: %q", got)
	}
	// Control: no row, so the phone is nobody's: nothing is planned on it.
	if got := planStrings(tetherDesired(t), phonesActual(phoneLink("usb3", "rndis_host", "2-1", "A1", 3))); len(got) != 0 {
		t.Fatalf("an unconfigured phone was touched: %q", got)
	}
	// Control: a row for another phone's serial leaves it alone too.
	d = tetherDesired(t, map[string]any{"name": "tether0", "serial": "B2"})
	if got := planStrings(d, phonesActual(phoneLink("usb3", "rndis_host", "2-1", "A1", 3))); len(opsFor(got, "usb3")) != 0 || len(opsFor(got, "tether0")) != 0 {
		t.Fatalf("a phone of another serial was claimed: %q", got)
	}
}

// The protocol picks the driver: an ncm row doesn't take an RNDIS phone, an rndis row does.
func TestTetherProtocolMatchesTheDriver(t *testing.T) {
	ph := phoneLink("usb0", "rndis_host", "2-1", "A1", 1)
	for _, c := range []struct {
		protocol string
		want     bool
	}{{"ncm", false}, {"iphone", false}, {"ecm", false}, {"rndis", true}, {"any", true}} {
		d := tetherDesired(t, map[string]any{"name": "tether0", "protocol": c.protocol})
		a := phonesActual(ph)
		a.claim(d.Links)
		if _, got := a.Tethers[d.Links[0].ID]; got != c.want {
			t.Errorf("protocol=%s: claimed %v, wanted %v", c.protocol, got, c.want)
		}
	}
	// A link no tether driver has is never a tether, whatever the row says: a plain port, and a USB
	// network adapter of another driver.
	d := tetherDesired(t, map[string]any{"name": "tether0"})
	a := phonesActual(LinkInfo{Name: "eth9", Kind: "ethernet", PermMAC: "02:00:5e:00:00:09"}, phoneLink("tether0", "r8152", "2-3", "X", 8))
	a.claim(d.Links)
	if len(a.Tethers) != 0 {
		t.Errorf("a plain port was claimed: %v", a.Tethers)
	}
}

// Two phones and an "any" row: the lowest port path wins at first, the other is listed and stays
// unconfigured; the phone the row has keeps it when one appears on a lower port (A-3081).
func TestTetherClaimIsDeterministicAndSticky(t *testing.T) {
	d := tetherDesired(t, map[string]any{"name": "tether0"})
	id := d.Links[0].ID
	a := phonesActual(phoneLink("usb1", "cdc_ncm", "2-10", "A1", 1), phoneLink("usb2", "cdc_ncm", "2-2", "B2", 2))
	a.claim(d.Links)
	if a.Tethers[id] != "usb2" || !slices.Equal(a.TetherAlso[id], []string{"2-10"}) {
		t.Fatalf("the lowest port path (2-2 before 2-10): %v, also %v", a.Tethers, a.TetherAlso)
	}
	// The row has 2-10 (it carries the name); a phone on 2-2 arrives: the row keeps its own.
	a = phonesActual(phoneLink("tether0", "cdc_ncm", "2-10", "A1", 1), phoneLink("usb2", "cdc_ncm", "2-2", "B2", 2))
	a.claim(d.Links)
	if a.Tethers[id] != "tether0" || !slices.Equal(a.TetherAlso[id], []string{"2-2"}) {
		t.Fatalf("the row's own phone was taken over: %v, also %v", a.Tethers, a.TetherAlso)
	}
	if got := planStrings(d, a); len(opsFor(got, "usb2")) != 0 {
		t.Fatalf("the second phone was touched: %q", got)
	}
	// Two "any" rows take one phone each, in row order.
	d = tetherDesired(t, map[string]any{"name": "tether0"}, map[string]any{"name": "tether1"})
	a = phonesActual(phoneLink("usb1", "cdc_ncm", "2-1", "A1", 1), phoneLink("usb2", "cdc_ncm", "2-2", "B2", 2))
	a.claim(d.Links)
	if a.Tethers[d.Links[0].ID] != "usb1" || a.Tethers[d.Links[1].ID] != "usb2" {
		t.Fatalf("two rows: %v", a.Tethers)
	}
	// A row's name taken by a device it doesn't match is not its device.
	d = tetherDesired(t, map[string]any{"name": "tether0", "serial": "B2"})
	a = phonesActual(phoneLink("tether0", "cdc_ncm", "2-1", "A1", 1), phoneLink("usb2", "cdc_ncm", "2-2", "B2", 2))
	a.claim(d.Links)
	if a.Tethers[d.Links[0].ID] != "usb2" {
		t.Fatalf("by serial: %v", a.Tethers)
	}
}

// A missing tether is a drift that never fails a commit, as a missing port's (A-3083), and the alarm
// follows expect-present: a standby says nothing.
func TestMissingTetherDriftAndAlarm(t *testing.T) {
	for _, expect := range []bool{false, true} {
		d := tetherDesired(t, map[string]any{"name": "tether0", "expect-present": expect})
		a := phonesActual()
		drift := verifyLinks(&d, a)
		if len(drift) != 1 || !strings.HasPrefix(drift[0].Got, "interface-missing") || drift[0].MustHold {
			t.Fatalf("expect-present=%v: %+v", expect, drift)
		}
		al := tetherAlerts(d.Links, phonesActual())
		if expect && (len(al) != 1 || al[0].Kind != "usb-tether-missing:tether0" || al[0].Severity != "warning") {
			t.Errorf("expect-present=yes, no phone: %+v", al)
		}
		if !expect && len(al) != 0 {
			t.Errorf("a standby alarmed: %+v", al)
		}
		// Control: the phone is there, no alarm either way.
		if al := tetherAlerts(d.Links, phonesActual(phoneLink("tether0", "rndis_host", "2-1", "A1", 1))); len(al) != 0 {
			t.Errorf("expect-present=%v, phone there: %+v", expect, al)
		}
	}
	// A disabled row expects nothing.
	d := tetherDesired(t, map[string]any{"name": "tether0", "expect-present": true, "disabled": true})
	if al := tetherAlerts(d.Links, phonesActual()); len(al) != 0 {
		t.Errorf("disabled: %+v", al)
	}
}

// Removing the row leaves the phone down and unconfigured, not released as a port to its own name.
func TestRemovedTetherRowLeavesThePhoneDown(t *testing.T) {
	a := phonesActual(phoneLink("tether0", "rndis_host", "2-1", "A1", 1))
	a.Owned["01J0000000000000000000T00A"] = OwnedLink{Name: "tether0", Kind: "ethernet", Path: iface.USBTether.Path}
	d := tetherDesired(t)
	ops := planLinks(&d, d.Links, a)
	if len(ops) != 1 || ops[0].Data.(linkAction).Do != "release-tether" {
		t.Fatalf("%+v", ops)
	}
}

// iPhone descriptors: the first configuration has no network function, the fourth has ff/fd/01.
func iphoneDescriptors() []byte {
	dev := []byte{18, 1, 0, 2, 0, 0, 0, 64, 0xac, 0x05, 0xa8, 0x12, 0, 1, 1, 2, 3, 2}
	c1 := []byte{9, 2, 18, 0, 1, 1, 0, 0x80, 250, 9, 4, 0, 0, 0, 6, 1, 1, 0}
	c4 := []byte{9, 2, 36, 0, 2, 4, 0, 0x80, 250, 9, 4, 0, 0, 0, 6, 1, 1, 0, 9, 4, 2, 1, 2, 0xff, 0xfd, 0x01, 0}
	c4[2] = byte(len(c4))
	return append(append(dev, c1...), c4...)
}

// usb-configuration=auto selects an iPhone's network configuration, the iphone and any protocols only;
// a device already in one is left alone, and a number selects that one (A-3082).
func TestTetherSelectsTheNetworkConfiguration(t *testing.T) {
	fns := parseFunctions(iphoneDescriptors())
	if len(fns) != 2 || len(fns[1]) != 0 || !slices.Equal(fns[4], []string{"iphone"}) {
		t.Fatalf("%v", fns)
	}
	dev := USBDevice{Port: "2-1", Vendor: "05ac", Product: "12a8", Serial: "S1", Configuration: 1, Functions: fns}
	for _, c := range []struct {
		fields map[string]any
		want   int
	}{
		{map[string]any{"name": "t"}, 4},
		{map[string]any{"name": "t", "protocol": "iphone"}, 4},
		{map[string]any{"name": "t", "protocol": "ncm"}, 0},
		{map[string]any{"name": "t", "vendor-id": "05AC", "serial": "S1"}, 4},
		{map[string]any{"name": "t", "serial": "S2"}, 0},
		{map[string]any{"name": "t", "usb-configuration": 1}, 0},
		{map[string]any{"name": "t", "usb-configuration": 4}, 4},
	} {
		d := tetherDesired(t, c.fields)
		if got := d.Links[0].Tether.wantConfiguration(dev); got != c.want {
			t.Errorf("%v: %d, wanted %d", c.fields, got, c.want)
		}
	}
	in4 := dev
	in4.Configuration = 4
	if got := tetherDesired(t, map[string]any{"name": "t"}).Links[0].Tether.wantConfiguration(in4); got != 0 {
		t.Errorf("already in its network configuration: %d", got)
	}
	// The plan: the switch, once nothing has the row.
	d := tetherDesired(t, map[string]any{"name": "tether0"})
	a := phonesActual()
	a.USBDevices = []USBDevice{dev}
	if got := planStrings(d, a); len(got) != 1 || !strings.Contains(got[0], "USB device 2-1 to configuration 4") {
		t.Fatalf("%q", got)
	}
}

// The NCM knobs: written only to a cdc_ncm link, and refused above what the device offers.
func TestTetherNCMKnobs(t *testing.T) {
	d := tetherDesired(t, map[string]any{"name": "tether0", "ncm-rx-max": 32768, "ncm-ndp-to-end": true, "ncm-tx-timer": 400})
	ph := phoneLink("tether0", "cdc_ncm", "2-1", "A1", 1)
	ph.USB.NCM = map[string]string{"rx_max": "16384", "tx_timer_usecs": "400", "ndp_to_end": "N", "dwNtbInMaxSize": "16384"}
	cs := diffNCM(d.Links[0].Tether, ph.USB)
	if len(cs) != 2 || cs[0].Knob != "rx_max" || cs[0].Refused == "" || cs[1].Knob != "ndp_to_end" || cs[1].To != "1" {
		t.Fatalf("%+v", cs)
	}
	ph.USB.NCM["dwNtbInMaxSize"] = "65536"
	if cs := diffNCM(d.Links[0].Tether, ph.USB); cs[0].Refused != "" {
		t.Fatalf("within the offer: %+v", cs)
	}
	ph.USB.Driver = "rndis_host"
	if cs := diffNCM(d.Links[0].Tether, ph.USB); len(cs) != 0 {
		t.Fatalf("an RNDIS phone: %+v", cs)
	}
}

// doOf is each op's action and the name it acts on, in plan order.
func doOf(d LinksDesired, a *LinksActual) []string {
	var out []string
	for _, op := range planLinks(&d, d.Links, a) {
		la := op.Data.(linkAction)
		out = append(out, la.Do+" "+la.Spec.Name)
	}
	return out
}

// A row edited so that the phone it holds no longer matches lets go of it: the phone, still named
// after the row and up, is taken out of service as one no row matches is at boot (A-3115). The
// control is the same phone under a row that still matches: nothing is planned on it.
func TestUnmatchedTetherIsTakenOutOfService(t *testing.T) {
	held := func() *LinksActual {
		ph := phoneLink("tether0", "rndis_host", "1-5", "A1", 4)
		ph.Up = true
		a := phonesActual(ph)
		a.Owned["01J0000000000000000000T00A"] = OwnedLink{Name: "tether0", Kind: "ethernet", Path: iface.USBTether.Path, Index: 4}
		return a
	}
	d := tetherDesired(t, map[string]any{"name": "tether0", "vendor-id": "18d1", "product-id": "ffff", "expect-present": true})
	got := doOf(d, held())
	if !slices.Equal(got, []string{"unmatch-tether tether0"}) {
		t.Fatalf("the phone the row no longer matches: %q, wanted only it taken out of service", got)
	}
	// Positive control: the row still matches, so the phone keeps its name, its state and the row.
	d = tetherDesired(t, map[string]any{"name": "tether0", "vendor-id": "18d1", "product-id": "4ee3", "expect-present": true})
	if got := doOf(d, held()); len(got) != 0 {
		t.Fatalf("a phone the row still matches was touched: %q", got)
	}
	// A link that carries the row's name and isn't a tether at all is not a phone to let go of.
	d = tetherDesired(t, map[string]any{"name": "tether0", "product-id": "ffff"})
	a := phonesActual(LinkInfo{Index: 7, Name: "tether0", Kind: "ethernet", PermMAC: "02:00:5e:00:00:07", Up: true})
	if got := doOf(d, a); slices.ContainsFunc(got, func(s string) bool { return strings.HasPrefix(s, "unmatch-tether") }) {
		t.Fatalf("a port that isn't a phone was let go of as one: %q", got)
	}
	// Nor is a phone another row now matches: that row renames it, and nothing takes it down.
	d = tetherDesired(t, map[string]any{"name": "tether0", "product-id": "ffff"}, map[string]any{"name": "tether1", "product-id": "4ee3"})
	if got := doOf(d, held()); !slices.Equal(got, []string{"update tether1"}) {
		t.Fatalf("a phone another row matches: %q", got)
	}
}

// The row's name is held by a phone it no longer matches, and another phone matches it: the first is
// let go of before the second takes the name, so the plan has no conflict (A-3115).
func TestUnmatchedTetherFreesTheNameFirst(t *testing.T) {
	d := tetherDesired(t, map[string]any{"name": "tether0", "serial": "B2"})
	a := phonesActual(phoneLink("tether0", "cdc_ncm", "2-1", "A1", 1), phoneLink("usb2", "cdc_ncm", "2-2", "B2", 2))
	got := doOf(d, a)
	if len(got) < 2 || got[0] != "unmatch-tether tether0" || !slices.Contains(got, "update tether0") || slices.ContainsFunc(got, func(s string) bool { return strings.HasPrefix(s, "conflict") }) {
		t.Fatalf("%q", got)
	}
}

// Verify says so while a phone no row matches still has a row's name: the status would otherwise say
// no-device while the kernel has it running under that name (A-3115). Control: the matching phone.
func TestUnmatchedTetherUnderTheRowsNameIsDrift(t *testing.T) {
	ph := phoneLink("tether0", "rndis_host", "1-5", "A1", 4)
	ph.Up = true
	d := tetherDesired(t, map[string]any{"name": "tether0", "product-id": "ffff"})
	var must []string
	for _, dr := range verifyLinks(&d, phonesActual(ph)) {
		if dr.MustHold {
			must = append(must, dr.Field+" "+dr.Got)
		}
	}
	if len(must) != 1 || !strings.Contains(must[0], "tether0") {
		t.Fatalf("binding drift for the unmatched phone: %q", must)
	}
	d = tetherDesired(t, map[string]any{"name": "tether0", "product-id": "4ee3"})
	for _, dr := range verifyLinks(&d, phonesActual(ph)) {
		t.Errorf("the matching phone: %+v", dr)
	}
}

// A removed row whose name a new row has taken, with the phone it matches, only forgets its record: the
// phone is the new row's, and taking it down would undo that row (A-3115). Control: with no new row,
// the phone is let go of.
func TestRemovedTetherRowSparesAPhoneAnotherRowHas(t *testing.T) {
	a := phonesActual(phoneLink("tether0", "rndis_host", "2-1", "A1", 1))
	a.Owned["01J0000000000000000000T00Z"] = OwnedLink{Name: "tether0", Kind: "ethernet", Path: iface.USBTether.Path}
	d := tetherDesired(t, map[string]any{"name": "tether0", "disabled": true})
	if got := doOf(d, a); !slices.Equal(got, []string{"forget tether0"}) {
		t.Fatalf("%q", got)
	}
	d = tetherDesired(t)
	if got := doOf(d, a); !slices.Equal(got, []string{"release-tether tether0"}) {
		t.Fatalf("control: %q", got)
	}
}

// A device a row already has through one protocol is not switched to another configuration for
// a second row of another protocol, which would take the first row's link away and, a pass later,
// be switched back. One phone, an ecm function in configuration 1 and an ncm one in 2; row ta (ecm) has
// the phone in configuration 1; row tb (ncm, any identity) must not switch it. The control is the same
// phone with no link up: nothing has it, so tb's switch is planned.
func TestASecondTetherRowDoesNotSwitchAPhoneAnotherRowHas(t *testing.T) {
	dev := USBDevice{Port: "2-1", Vendor: "18d1", Product: "4ee3", Serial: "S1", Configuration: 1,
		Functions: map[int][]string{1: {"ecm"}, 2: {"ncm"}}}
	d := tetherDesired(t, map[string]any{"name": "ta", "protocol": "ecm"}, map[string]any{"name": "tb", "protocol": "ncm"})
	has := phonesActual(phoneLink("usb0", "cdc_ether", "2-1", "S1", 1))
	has.USBDevices = []USBDevice{dev}
	for _, s := range planStrings(d, has) {
		if strings.Contains(s, "to configuration") {
			t.Errorf("a phone another row has was to be switched: %s", s)
		}
	}
	free := phonesActual()
	free.USBDevices = []USBDevice{dev}
	var switches int
	for _, s := range planStrings(d, free) {
		if strings.Contains(s, "USB device 2-1 to configuration 2") {
			switches++
		}
	}
	if switches != 1 {
		t.Errorf("control: with nothing having the phone, %d switches to configuration 2, want 1", switches)
	}
}

// An Ethernet row for a port that is absent (eth9) and a phone the kernel named eth9, which
// no tether row has: the phone is let go of (taken down, named back usbN), so nothing that acts by the
// name eth9 raises it. Controls: the phone under a kernel name no row has is left alone, and a real
// port named eth9 is not a phone, so it is not touched.
func TestAPhoneUnderAnAbsentPortsNameIsLetGo(t *testing.T) {
	d := func() LinksDesired {
		e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
			b.Put("/interface/ethernet", row(t, o["/interface/ethernet"], "01J0000000000000000000E00A", map[string]any{"name": "eth9", "default-name": "eth9"}))
		})
		ds, err := (&Links{}).Desired(e)
		if err != nil {
			t.Fatal(err)
		}
		return ds.(LinksDesired)
	}()
	unmatch := func(a *LinksActual) bool {
		return slices.Contains(doOf(d, a), "unmatch-tether eth9")
	}
	if !unmatch(phonesActual(phoneLink("eth9", "cdc_ncm", "2-1", "S1", 3))) {
		t.Error("a phone named eth9 under an absent port's row was not let go of")
	}
	if unmatch(phonesActual(phoneLink("usb0", "cdc_ncm", "2-1", "S1", 3))) {
		t.Error("control: a phone under a name no row has was let go of")
	}
	port := LinkInfo{Index: 4, Name: "eth9", Kind: "ethernet", MAC: "02:00:5e:00:00:04", PermMAC: "02:00:5e:00:00:04", MTU: 1500}
	if unmatch(phonesActual(port)) {
		t.Error("control: a real port named eth9 was let go of as a phone")
	}
}
