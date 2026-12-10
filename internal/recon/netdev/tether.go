package netdev

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/iphone"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/iface"
)

// USBInfo is a USB network device's identity and the driver's knobs, read from sysfs for a link whose
// driver is a tether driver (A-3081). A link with none is not a tether.
type USBInfo struct {
	Driver                    string // rndis_host, cdc_ncm, cdc_ether, ipheth
	Vendor, Product, Serial   string
	Manufacturer, ProductName string
	Port                      string // the USB device's sysfs name, such as 2-1 or 3-1.4
	// Bus and Dev are the numbers of its device node, /dev/bus/usb/<bus>/<dev>.
	Bus, Dev int
	Speed                     string
	Configuration             int
	// NCM is cdc_ncm's sysfs group, by file: what the knobs are now and what the device offers.
	NCM map[string]string
}

// USBDevice is a USB device as sysfs has it, with what each of its configurations offers: the
// configuration switch reads it for a device with no netdev yet (A-3082).
type USBDevice struct {
	Port                    string
	Vendor, Product, Serial string
	Configuration           int
	// Functions is each configuration's tether protocols, by configuration value.
	Functions map[int][]string
}

// TetherSpec is what a tether row asks: how to match the device, and its own knobs.
type TetherSpec struct {
	Protocol, Vendor, Product, Serial, Port string
	// Configuration is auto, or the configuration value to select.
	Configuration string
	ExpectPresent bool
	// NCM is the cdc_ncm sysfs files to write, by file, with their values.
	NCM map[string]string
}

// tetherDrivers are the drivers whose links are tethers.
var tetherDrivers = map[string]bool{"rndis_host": true, "cdc_ncm": true, "cdc_ether": true, "ipheth": true}

// ncmKnobs maps a row's field to cdc_ncm's sysfs file.
var ncmKnobs = []struct{ field, file string }{
	{"ncm-rx-max", "rx_max"}, {"ncm-tx-max", "tx_max"}, {"ncm-tx-timer", "tx_timer_usecs"},
	{"ncm-min-tx-packets", "min_tx_pkt"}, {"ncm-ndp-to-end", "ndp_to_end"},
}

func tetherSpec(r schema.EffRow) *TetherSpec {
	t := &TetherSpec{Protocol: iface.TetherProtocol(r.Get("protocol")), Vendor: strings.ToLower(r.Get("vendor-id").Str()),
		Product: strings.ToLower(r.Get("product-id").Str()), Serial: r.Get("serial").Str(), Port: r.Get("usb-port").Str(),
		Configuration: "auto", ExpectPresent: r.Get("expect-present").Bool(), NCM: map[string]string{}}
	if c := r.Get("usb-configuration"); !c.IsZero() && !c.IsWord("auto") {
		t.Configuration = strconv.FormatInt(c.Int(), 10)
	}
	for _, k := range ncmKnobs {
		v := r.Get(k.field)
		if v.IsZero() {
			continue
		}
		if k.file == "ndp_to_end" {
			t.NCM[k.file] = map[bool]string{true: "1", false: "0"}[v.Bool()]
		} else {
			t.NCM[k.file] = strconv.FormatInt(v.Int(), 10)
		}
	}
	return t
}

// identity says whether a USB device is the one the row names, leaving the protocol aside.
func (t *TetherSpec) identity(vendor, product, serial, port string) bool {
	return (t.Vendor == "" || t.Vendor == strings.ToLower(vendor)) && (t.Product == "" || t.Product == strings.ToLower(product)) &&
		(t.Serial == "" || t.Serial == serial) && (t.Port == "" || t.Port == port)
}

// matches says whether a tether link is one this row takes.
func (t *TetherSpec) matches(u *USBInfo) bool {
	if u == nil || !tetherDrivers[u.Driver] {
		return false
	}
	if t.Protocol != "any" && iface.TetherDrivers[t.Protocol] != u.Driver {
		return false
	}
	return t.identity(u.Vendor, u.Product, u.Serial, u.Port)
}

// whyNot says, for a USB network device, the first match field of the row that it does not meet, naming
// the field and both values, or "" when it meets every one.
func (t *TetherSpec) whyNot(u *USBInfo) string {
	if u == nil || !tetherDrivers[u.Driver] {
		return ""
	}
	if t.Protocol != "any" && iface.TetherDrivers[t.Protocol] != u.Driver {
		return "protocol " + t.Protocol + " wants the " + iface.TetherDrivers[t.Protocol] + " driver, and it is on " + u.Driver
	}
	for _, f := range []struct{ name, want, got string }{
		{"vendor-id", t.Vendor, strings.ToLower(u.Vendor)}, {"product-id", t.Product, strings.ToLower(u.Product)},
		{"serial", t.Serial, u.Serial}, {"usb-port", t.Port, u.Port},
	} {
		if f.want != "" && f.want != f.got {
			return f.name + " wants " + f.want + ", and it has " + f.got
		}
	}
	return ""
}

// noMatchReason is what a row that has no device says of why: for each USB network device plugged in, the
// field of the row it does not meet, or that none is plugged in. A device the row does meet but another row
// has is said so.
func noMatchReason(t *TetherSpec, links map[string]LinkInfo) string {
	var out []string
	for _, l := range links {
		if l.USB == nil || !tetherDrivers[l.USB.Driver] {
			continue
		}
		if w := t.whyNot(l.USB); w != "" {
			out = append(out, "the device on "+l.USB.Port+" ("+l.Name+") does not match: "+w)
		} else {
			out = append(out, "the device on "+l.USB.Port+" ("+l.Name+") matches, and another row has it")
		}
	}
	if len(out) == 0 {
		return "no USB network device is plugged in with a driver of its own"
	}
	slices.Sort(out)
	return strings.Join(out, "; ")
}

// tetherAfterSwitch waits for the network device a USB configuration switch makes at a port and returns
// the row's changes to it, so the rename and the raise happen in the same apply and not only at the next
// pass: a commit is verified straight after it. It returns false when no device came in time, which the
// next pass then handles.
func tetherAfterSwitch(ctx context.Context, read func(context.Context) (*LinksActual, error), spec LinkSpec, port string, wait, poll time.Duration) (LinkInfo, []change, bool) {
	deadline := time.Now().Add(wait)
	for {
		if a, err := read(ctx); err == nil && a != nil {
			a.claim([]LinkSpec{spec})
			if li, ok := a.tether(&spec); ok && li.USB != nil && li.USB.Port == port {
				changes, _ := diffLink(&spec, li, a, indexNames(a), false)
				return li, changes, true
			}
		}
		if !time.Now().Before(deadline) || ctx.Err() != nil {
			return LinkInfo{}, nil, false
		}
		select {
		case <-ctx.Done():
			return LinkInfo{}, nil, false
		case <-time.After(poll):
		}
	}
}

// raiseTether sets a tether link up and reads it back, until it is up or the time is out. A phone's driver
// may refuse or drop the first set-up while it is still enabling its network function, as ipheth does just
// after a configuration switch, so a set-up that returned nothing is not taken as done. It returns whether
// the link is up; the verify that follows judges a link that is not.
func raiseTether(ctx context.Context, get func() (LinkInfo, bool), set func(LinkInfo) error, wait, poll time.Duration) bool {
	deadline := time.Now().Add(wait)
	for {
		if li, ok := get(); ok {
			if li.Up {
				return true
			}
			_ = set(li)
			if li, ok = get(); ok && li.Up {
				return true
			}
		}
		if !time.Now().Before(deadline) || ctx.Err() != nil {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(poll):
		}
	}
}

// portLess orders USB port paths by their numbers, so 1-2 comes before 1-10.
func portLess(a, b string) bool {
	num := func(s string) []int {
		var out []int
		for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == '-' || r == '.' || r == ':' }) {
			n, _ := strconv.Atoi(p)
			out = append(out, n)
		}
		return out
	}
	return slices.Compare(num(a), num(b)) < 0
}

// claimTethers gives each tether row its device (A-3081). Rows go in config order, and each takes at
// most one device. A row keeps the device it has, the one with its name, while that still matches, so a
// second phone never takes a row over; a row with none takes the lowest port path among the matching
// devices nobody has. also lists, for each row, the matching devices it didn't take, by port.
func claimTethers(specs []*LinkSpec, links map[string]LinkInfo) (claims map[string]string, also map[string][]string) {
	claims, also = map[string]string{}, map[string][]string{}
	var devs []LinkInfo
	for _, l := range links {
		if l.USB != nil && tetherDrivers[l.USB.Driver] {
			devs = append(devs, l)
		}
	}
	slices.SortFunc(devs, func(a, b LinkInfo) int {
		if a.USB.Port != b.USB.Port {
			if portLess(a.USB.Port, b.USB.Port) {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Name, b.Name)
	})
	taken := map[string]bool{}
	for _, s := range specs {
		if l, ok := links[s.Name]; ok && s.Tether.matches(l.USB) {
			claims[s.ID], taken[l.Name] = l.Name, true
		}
	}
	for _, s := range specs {
		if _, ok := claims[s.ID]; ok {
			continue
		}
		for _, l := range devs {
			if !taken[l.Name] && s.Tether.matches(l.USB) {
				claims[s.ID], taken[l.Name] = l.Name, true
				break
			}
		}
	}
	for _, s := range specs {
		for _, l := range devs {
			if claims[s.ID] != l.Name && s.Tether.matches(l.USB) {
				also[s.ID] = append(also[s.ID], l.USB.Port)
			}
		}
	}
	return claims, also
}

// tetherSpecs are the tether rows of a set of links, in their order.
func tetherSpecs(links []LinkSpec) []*LinkSpec {
	var out []*LinkSpec
	for i := range links {
		if links[i].Tether != nil {
			out = append(out, &links[i])
		}
	}
	return out
}

// claim works out every tether row's device for this read of the kernel, once.
func (a *LinksActual) claim(links []LinkSpec) {
	a.Tethers, a.TetherAlso = claimTethers(tetherSpecs(links), a.Links)
}

// tether finds a tether row's device: its claim, or with no claims worked out, the row alone's.
func (a *LinksActual) tether(d *LinkSpec) (LinkInfo, bool) {
	claims := a.Tethers
	if claims == nil {
		claims, _ = claimTethers([]*LinkSpec{d}, a.Links)
	}
	n, ok := claims[d.ID]
	if !ok {
		return LinkInfo{}, false
	}
	l, ok := a.Links[n]
	return l, ok
}

// unmatchedTether is the phone that carries a row's name while no tether row has claimed it, as when the
// row's match was edited so it no longer takes the phone it held (A-3115). The row may be any link row:
// a phone the kernel names eth9 while an Ethernet row for an absent eth9 waits is let go of too, as
// anything acting by that name would otherwise raise it. Only a link a tether driver
// has counts: anything else with the name is not a phone to let go of. Claims must be worked out.
func (a *LinksActual) unmatchedTether(l *LinkSpec) (LinkInfo, bool) {
	li, ok := a.Links[l.Name]
	if !ok || li.USB == nil || !tetherDrivers[li.USB.Driver] {
		return LinkInfo{}, false
	}
	return li, !a.claimed(li.Name)
}

// deviceClaimed says whether a tether row has a link of the USB device at this port in this pass.
func (a *LinksActual) deviceClaimed(port string) bool {
	for _, li := range a.Links {
		if li.USB != nil && li.USB.Port == port && a.claimed(li.Name) {
			return true
		}
	}
	return false
}

// claimed says whether a tether row has the link of this name in this pass.
func (a *LinksActual) claimed(name string) bool {
	for _, n := range a.Tethers {
		if n == name {
			return true
		}
	}
	return false
}

// Each tether protocol's USB interface class, subclass and protocol, as the drivers match them.
var tetherFunctions = map[string][][3]byte{
	"rndis":  {{0xe0, 0x01, 0x03}, {0x02, 0x02, 0xff}, {0xef, 0x04, 0x01}},
	"ncm":    {{0x02, 0x0d, 0x00}},
	"ecm":    {{0x02, 0x06, 0x00}},
	"iphone": {{0xff, 0xfd, 0x01}},
}

// parseFunctions reads a USB device's raw descriptors, the device's then every configuration's, as
// sysfs gives them, into each configuration's tether protocols.
func parseFunctions(b []byte) map[int][]string {
	out := map[int][]string{}
	conf := -1
	for len(b) >= 2 {
		n := int(b[0])
		if n < 2 || n > len(b) {
			break
		}
		switch b[1] {
		case 2:
			if n >= 6 {
				conf = int(b[5])
				if _, ok := out[conf]; !ok {
					out[conf] = nil
				}
			}
		case 4:
			if n >= 9 && conf >= 0 {
				triple := [3]byte{b[5], b[6], b[7]}
				for p, fs := range tetherFunctions {
					if slices.Contains(fs, triple) && !slices.Contains(out[conf], p) {
						out[conf] = append(out[conf], p)
					}
				}
			}
		}
		b = b[n:]
	}
	for c := range out {
		slices.Sort(out[c])
	}
	return out
}

// wantConfiguration is the configuration a row would select on a device, or 0 for none. auto selects
// one with the row's protocol when the current one has none, the lowest such value; a number selects
// that one, if the device has it.
func (t *TetherSpec) wantConfiguration(d USBDevice) int {
	if !t.identity(d.Vendor, d.Product, d.Serial, d.Port) {
		return 0
	}
	has := func(c int) bool {
		for _, p := range d.Functions[c] {
			if t.Protocol == "any" || t.Protocol == p {
				return true
			}
		}
		return false
	}
	if t.Configuration != "auto" {
		c, _ := strconv.Atoi(t.Configuration)
		if _, ok := d.Functions[c]; ok && c != d.Configuration && has(c) {
			return c
		}
		return 0
	}
	if has(d.Configuration) {
		return 0
	}
	var cs []int
	for c := range d.Functions {
		if has(c) {
			cs = append(cs, c)
		}
	}
	if len(cs) == 0 {
		return 0
	}
	slices.Sort(cs)
	return cs[0]
}

// diffNCM is what a row asks of cdc_ncm that differs, on a link that driver has. A value above what the
// device offers is refused, as the driver would refuse it.
func diffNCM(t *TetherSpec, u *USBInfo) []change {
	if t == nil || u == nil || u.Driver != "cdc_ncm" {
		return nil
	}
	var out []change
	for _, k := range ncmKnobs {
		want, ok := t.NCM[k.file]
		if !ok || normNCM(u.NCM[k.file]) == want {
			continue
		}
		c := change{What: "ncm", Field: k.field, Knob: k.file, From: u.NCM[k.file], To: want}
		limit := map[string]string{"rx_max": "dwNtbInMaxSize", "tx_max": "dwNtbOutMaxSize"}[k.file]
		if lim, err := strconv.Atoi(u.NCM[limit]); limit != "" && err == nil && lim > 0 {
			if w, _ := strconv.Atoi(want); w > lim {
				c.Refused = "the device offers at most " + u.NCM[limit] + " bytes"
			}
		}
		out = append(out, c)
	}
	return out
}

// normNCM reads the driver's Y and N as the 1 and 0 written.
func normNCM(v string) string {
	switch strings.TrimSpace(v) {
	case "Y", "y":
		return "1"
	case "N", "n":
		return "0"
	}
	return strings.TrimSpace(v)
}

// usbConfigOps selects the configuration with the network function on a device a tether row matches
// and nothing has claimed (A-3082). The netdev appears once the device is in it.
func usbConfigOps(l LinkSpec, a *LinksActual) []recon.Op {
	for _, d := range a.USBDevices {
		if a.deviceClaimed(d.Port) {
			continue // another row has it, and a switch would take that row's link away
		}
		if c := l.Tether.wantConfiguration(d); c != 0 {
			return []recon.Op{{Kind: "update", Object: "usb-tether " + l.Name, Detail: fmt.Sprintf("USB device %s to configuration %d", d.Port, c), Impact: schema.Flap,
				Data: linkAction{Do: "usb-config", Spec: l, Changes: []change{{What: "usb-config", Field: "usb-configuration", Knob: d.Port, From: strconv.Itoa(d.Configuration), To: strconv.Itoa(c)}}}}}
		}
	}
	return nil
}

// tetherRowSpecs are a config's tether rows as specs, in their order, for the status.
func tetherRowSpecs(e *schema.Effective) []LinkSpec {
	var out []LinkSpec
	for _, r := range e.Rows(iface.USBTether.Path) {
		out = append(out, LinkSpec{ID: r.ID, Path: iface.USBTether.Path, Name: r.Get("name").Str(), Kind: "ethernet", Up: r.Enabled(), Tether: tetherSpec(r)})
	}
	return out
}

// Alerts implements recon.Alerter: a tether that should always be there and isn't (A-3083). A standby
// row, expect-present=no, says nothing while its phone is away.
func (s *Links) Alerts(ctx context.Context, desired recon.State) []recon.Alert {
	d, ok := desired.(LinksDesired)
	if !ok {
		return nil
	}
	out := s.refusedAlerts(d)
	var want []LinkSpec
	for _, l := range d.Links {
		if l.Tether != nil && l.Up {
			want = append(want, l)
		}
	}
	if len(want) == 0 {
		return out
	}
	got, err := s.Actual(ctx)
	if err != nil {
		// The links could not be read: the tether and iPhone alarms that stand stay.
		return append(out, recon.HoldOnly("usb-tether-missing:", "iphone-not-paired:"))
	}
	a := got.(*LinksActual)
	out = append(out, tetherAlerts(d.Links, a)...)
	return append(out, iphoneAlerts(d.Links, a, s.k.iphone)...)
}

func tetherAlerts(links []LinkSpec, a *LinksActual) []recon.Alert {
	a.claim(links)
	var out []recon.Alert
	for _, l := range links {
		if l.Tether == nil || !l.Tether.ExpectPresent || !l.Up {
			continue
		}
		if _, ok := a.Tethers[l.ID]; !ok {
			out = append(out, recon.Alert{Kind: "usb-tether-missing:" + l.Name, Severity: "warning",
				Detail: "the USB tether " + l.Name + " is expected to be plugged in, and no USB network device plugged in matches it"})
		}
	}
	return out
}

// isIPhone says whether a tether link is an Apple phone on the iPhone driver.
func isIPhone(u *USBInfo) bool {
	return u != nil && u.Driver == "ipheth" && strings.EqualFold(u.Vendor, iphone.AppleVendor)
}

// iphoneAlerts names an iPhone a row has that is plugged in with no carrier and that does not trust this
// box, so it will not come up until someone pairs it (A-3306). Locked and waiting for a tap are not
// raised: they pass when the owner acts, and the status says so.
func iphoneAlerts(links []LinkSpec, a *LinksActual, m *iphone.Manager) []recon.Alert {
	if m == nil {
		return nil
	}
	a.claim(links)
	var out []recon.Alert
	for _, l := range links {
		if l.Tether == nil || !l.Up {
			continue
		}
		n, ok := a.Tethers[l.ID]
		li := a.Links[n]
		if !ok || li.Carrier || !isIPhone(li.USB) {
			continue
		}
		r, known := m.Last(iphone.Phone{Port: li.USB.Port, Serial: li.USB.Serial, Bus: li.USB.Bus, Dev: li.USB.Dev})
		if !known || r.State != iphone.NotPaired && r.State != iphone.Denied {
			continue
		}
		out = append(out, recon.Alert{Kind: "iphone-not-paired:" + l.Name, Severity: "warning",
			Detail: "the iPhone on " + l.Name + " is plugged in but does not trust this box, so it carries no traffic: " + r.Message})
	}
	return out
}

// iphonePairing is the pairing a status shows. A link that is running means the phone is carrying traffic,
// and that is said; but an answer the box got from the phone, that it was refused or that the box holds no
// record, is not hidden by it: the phone may trust an earlier record of this box, and the owner is told so
// (a pair action refused with Don't Trust must show, whatever the link does).
func iphonePairing(l LinkInfo, r iphone.Result, known, installed bool) (string, string) {
	running := l.Running && l.Oper != 2
	switch {
	case running && known && (r.State == iphone.Denied || r.State == iphone.NotPaired):
		return string(r.State), r.Message + " (the link carries traffic anyway: the phone trusts an earlier pairing of this box)"
	case running:
		return string(iphone.Paired), "the phone trusts this box"
	case known:
		return string(r.State), r.Message
	case !installed:
		return string(iphone.Unavailable), "this image has no pairing tools"
	}
	return string(iphone.Unknown), "the pairing has not been checked yet"
}
