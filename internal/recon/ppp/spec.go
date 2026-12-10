// Package ppp runs the PPP WAN clients: one pppd per /interface/pppoe-client or
// /interface/l2tp-client row, supervised with Flintwall's own retry policy, reporting through
// the hook, its log file and its exit status (interfaces-vpn-ppp.md). What a session gives,
// its default routes, goes into the dynamic layer, so routes go through the one path that owns
// them and show as dynamic, named for the session.
package ppp

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema"
	pschema "flintwall.org/flintwall/internal/schema/ppp"
)

// Kinds of client.
const (
	KindPPPoE = "pppoe"
	KindL2TP  = "l2tp"
)

// Spec is one client, as the config wants it. Pure data: the password is a reference.
type Spec struct {
	ID   string
	Kind string
	Name string
	Path string
	// Parent is a PPPoE client's Ethernet-like interface.
	Parent string
	// Opts are pppd's options from the row, in order, without the fixed ones and without the
	// device or its plugin: those depend on the kind, and on what's dialled.
	Opts []string
	// PluginOpts are the PPPoE plugin's own options, which pppd only knows once the plugin is loaded.
	PluginOpts []string
	// MTU and MRU are pppd's mtu and mru: 0 for auto, worked out from the parent when dialling.
	MTU, MRU int
	// MTUSet and MRUSet say the row gave a number, so an L2TP client's family default never replaces it.
	MTUSet, MRUSet bool
	PasswordRef    string
	User        string
	// VLANPriority is -1 for none.
	VLANPriority int
	// Restart says when pppd has to be started again: a hash of everything it was started with.
	Restart string
	Live    Live
	// L2TP is an L2TP client's own settings. Nil for PPPoE.
	L2TP *L2TPSpec
}

// Live is what changes without restarting pppd.
type Live struct {
	Delay, MaxDelay time.Duration
	MaxFail         int
	ReconnectAt     string // HH:MM, or empty
	NeedV4, NeedV6  bool   // use-ipv4 or use-ipv6 required
	UseV4, UseV6    bool
	AcceptRA        bool
	AcceptRADefrtr  bool
	Autoconf        bool
	RAMetric        int
}

// Fixed pppd flags, none of them a setting (interfaces-vpn-ppp.md).
func fixedOpts(s *Spec, runDir, hookSocket string) []string {
	hooks := filepath.Join(runDir, "hooks")
	return []string{"nodetach", "ifname", s.Name, "ipparam", s.ID, "nodefaultroute", "noauth", "noipdefault",
		"usepeerdns", "noresolvconf", "refuse-eap", "hide-password", "debug",
		"logfile", LogFile(runDir, s.Name), "lcp-rtt-file", RTTFile(runDir, s.Name),
		"set", "FLINTWALL_HOOK_KIND=pppd", "set", "FLINTWALL_HOOK_OWNER=" + s.ID, "set", "FLINTWALL_HOOK_SOCKET=" + hookSocket,
		"ip-pre-up-script", filepath.Join(hooks, "ip-pre-up"), "ip-up-script", filepath.Join(hooks, "ip-up"),
		"ip-down-script", filepath.Join(hooks, "ip-down"), "ipv6-up-script", filepath.Join(hooks, "ipv6-up"),
		"ipv6-down-script", filepath.Join(hooks, "ipv6-down")}
}

// LogFile is where a client's pppd logs.
func LogFile(runDir, name string) string { return filepath.Join(runDir, name+".log") }

// RTTFile is where a client's pppd keeps its LCP echo round trips.
func RTTFile(runDir, name string) string { return filepath.Join(runDir, name+".rtt") }

// HookNames are the hook links pppd runs, one per event, all the same program.
var HookNames = []string{"ip-pre-up", "ip-up", "ip-down", "ipv6-up", "ipv6-down"}

func num(r schema.EffRow, field string) (int64, bool) {
	v := r.Get(field)
	if v.IsZero() {
		return 0, false
	}
	return v.Int(), true
}

// SpecOf reads one row. Pure.
func SpecOf(path string, r schema.EffRow) Spec {
	s := Spec{ID: r.ID, Path: path, Name: r.Get("name").Str(), PasswordRef: r.Get("password").Str(), User: r.Get("user").Str(), VLANPriority: -1}
	switch path {
	case pschema.PPPoEPath:
		s.Kind = KindPPPoE
		s.Parent = r.Get("interface").Str()
		if v := r.Get("vlan-priority"); !v.IsWord("none") && !v.IsZero() {
			s.VLANPriority = int(v.Int())
		}
	case pschema.L2TPPath:
		s.Kind = KindL2TP
		l := L2TPOf(r)
		s.L2TP = &l
	}
	o := []string{}
	add := func(x ...string) { o = append(o, x...) }
	if s.User != "" {
		add("user", s.User)
	}
	if v := r.Get("max-mtu"); !v.IsWord("auto") {
		s.MTU, s.MTUSet = int(v.Int()), true
	}
	if v := r.Get("max-mru"); !v.IsWord("auto") {
		s.MRU, s.MRUSet = int(v.Int()), true
	}
	l2tpCommitMTU(&s)
	if v := r.Get("mrru"); !v.IsWord("none") {
		add("multilink", "mrru", strconv.FormatInt(v.Int(), 10))
		if r.Get("mp-short-seq").Bool() {
			add("mpshortseq")
		}
		if e := r.Get("mp-endpoint"); !e.IsWord("auto") {
			add("endpoint", e.Str())
		}
	}
	interval, failure := int64(5), int64(0)
	if k := r.Get("keepalive-timeout"); k.IsWord("none") {
		interval = 0
	} else {
		// pppd gives up when it's about to send one past the count, so a count of the echoes that fit
		// in the timeout, less one, ends a dead session within it of the last reply, measured (A-228).
		failure = (k.Int()+4)/5 - 1
		if failure < 1 {
			failure = 1
		}
	}
	if i, ok := num(r, "lcp-echo-interval"); ok {
		if f, ok := num(r, "lcp-echo-failure"); ok {
			interval, failure = i, f
		}
	}
	add("lcp-echo-interval", strconv.FormatInt(interval, 10))
	if interval > 0 {
		add("lcp-echo-failure", strconv.FormatInt(failure, 10))
	}
	for _, f := range []string{"lcp-restart", "lcp-max-configure", "lcp-max-failure", "lcp-max-terminate",
		"ipcp-restart", "ipcp-max-configure", "ipcp-max-failure", "ipcp-max-terminate",
		"ipv6cp-restart", "ipv6cp-max-configure", "ipv6cp-max-failure", "ipv6cp-max-terminate",
		"pap-restart", "pap-max-authreq"} {
		if n, ok := num(r, f); ok {
			add(f, strconv.FormatInt(n, 10))
		}
	}
	if r.Get("lcp-echo-adaptive").Bool() {
		add("lcp-echo-adaptive")
	}
	for _, d := range []struct{ field, opt string }{{"max-session-time", "maxconnect"}, {"idle-timeout", "idle"}} {
		if v := r.Get(d.field); !v.IsZero() && !v.IsWord("unlimited") {
			add(d.opt, strconv.FormatInt(int64(dur(v)/time.Second), 10))
		}
	}
	if v := r.Get("active-filter").Str(); v != "" {
		add("active-filter", v)
	}
	if path := r.Path(); path != "" {
		if f := r.Effective().Registry.Object(path).Field("use-compression"); f != nil && !r.Get("use-compression").Bool() {
			add("noccp")
		}
		if f := r.Effective().Registry.Object(path).Field("vj-compression"); f != nil && !r.Get("vj-compression").Bool() {
			add("novj")
		}
		if f := r.Effective().Registry.Object(path).Field("field-compression"); f != nil && !r.Get("field-compression").Bool() {
			add("noaccomp", "nopcomp")
		}
	}
	if v := r.Get("local-address").Str(); v != "" {
		add(v+":", "ipcp-accept-local")
	}
	allowed := map[string]bool{}
	for _, a := range r.Get("allow").Items() {
		allowed[a.Str()] = true
	}
	for _, m := range []struct{ name, flag string }{{"mschap2", "refuse-mschap-v2"}, {"mschap1", "refuse-mschap"}, {"chap", "refuse-chap"}, {"pap", "refuse-pap"}} {
		if !allowed[m.name] {
			add(m.flag)
		}
	}
	use4, use6 := r.Get("use-ipv4").Str(), r.Get("use-ipv6").Str()
	if use4 == "no" {
		add("noip")
	} else if r.Get("peer-address-policy").IsWord("optional") {
		add("noremoteip")
	}
	if use6 == "no" {
		add("noipv6")
	} else {
		add("+ipv6")
		if r.Get("peer-address-policy6").IsWord("optional") {
			add("ipv6cp-noremote")
		}
		switch id := r.Get("ipv6-interface-id"); {
		case id.IsWord("auto"), id.IsZero():
		case id.IsWord("persistent"):
			add("ipv6cp-use-persistent")
		case id.IsWord("from-ipv4"):
			add("ipv6cp-use-ipaddr")
		default:
			add("ipv6", id.Str()+",")
		}
	}
	if s.Kind == KindPPPoE {
		if v := r.Get("service-name").Str(); v != "" {
			s.PluginOpts = append(s.PluginOpts, "pppoe-service", v)
		}
		if v := r.Get("ac-name").Str(); v != "" {
			s.PluginOpts = append(s.PluginOpts, "pppoe-ac", v)
		}
		if v := r.Get("ac-mac").Str(); v != "" {
			s.PluginOpts = append(s.PluginOpts, "pppoe-mac", v)
		}
		if v := r.Get("host-uniq").Str(); v != "" {
			s.PluginOpts = append(s.PluginOpts, "pppoe-host-uniq", strings.ToLower(v))
		}
		s.PluginOpts = append(s.PluginOpts, "pppoe-padi-timeout", strconv.FormatInt(r.Get("padi-timeout").Int(), 10),
			"pppoe-padi-attempts", strconv.FormatInt(r.Get("padi-attempts").Int(), 10), "pppoe-verbose", "1")
	}
	s.Opts = o
	s.Live = Live{
		Delay: dur(r.Get("reconnect-delay")), MaxDelay: dur(r.Get("reconnect-max-delay")), MaxFail: int(r.Get("maxfail").Int()),
		NeedV4: use4 == "required", NeedV6: use6 == "required", UseV4: use4 != "no", UseV6: use6 != "no",
		AcceptRA: r.Get("accept-ra").Bool(), AcceptRADefrtr: r.Get("accept-ra-defrtr").Bool(), Autoconf: r.Get("ipv6-autoconf").Bool(),
		RAMetric: int(r.Get("ra-default-metric").Int()),
	}
	if at := r.Get("reconnect-at"); !at.IsWord("none") && !at.IsZero() {
		s.Live.ReconnectAt = at.Str()
	}
	h := sha256.New()
	fmt.Fprintf(h, "%s\x00%s\x00%s\x00%d\x00%d\x00%d\x00%s\x00%s", s.Kind, s.Name, s.Parent, s.MTU, s.MRU, s.VLANPriority, s.PasswordRef, strings.Join(o, "\x00"))
	fmt.Fprintf(h, "\x00%s", strings.Join(s.PluginOpts, "\x00"))
	if s.L2TP != nil {
		fmt.Fprintf(h, "\x00%+v", *s.L2TP)
	}
	s.Restart = hex.EncodeToString(h.Sum(nil))[:16]
	return s
}

func dur(v schema.Value) time.Duration {
	d, err := schema.ParseDuration(v.Str())
	if err != nil {
		return 0
	}
	return time.Duration(d)
}

// l2tpCommitMTU fills an L2TP client's auto mtu and mru when the server is an address, which fixes
// the family now. A name waits for the attempt (L2TPAuto).
func l2tpCommitMTU(s *Spec) {
	if s.L2TP == nil {
		return
	}
	if a, err := netip.ParseAddr(s.L2TP.ConnectTo); err == nil {
		d := pschema.L2TPDefaultMTU(!a.Unmap().Is4())
		if s.MTU == 0 {
			s.MTU = d
		}
		if s.MRU == 0 {
			s.MRU = d
		}
	}
}

// L2TPAuto settles an L2TP client's mtu and mru once an attempt has said which address it uses.
// Values the spec already holds, explicit or worked out at commit for an address, stay. It returns
// the notes for status: each value and where it came from.
func L2TPAuto(s *Spec, resolved string) (mtu, mru int, noteMTU, noteMRU string) {
	v6 := false
	if a, err := netip.ParseAddr(resolved); err == nil {
		v6 = !a.Unmap().Is4()
	}
	fam := "ipv4 underlay"
	if v6 {
		fam = "ipv6 underlay"
	}
	one := func(have int, explicit bool) (int, string) {
		if explicit {
			return have, strconv.Itoa(have) + " (explicit)"
		}
		d := pschema.L2TPDefaultMTU(v6)
		return d, strconv.Itoa(d) + " (default, " + fam + ")"
	}
	mtu, noteMTU = one(s.MTU, s.MTUSet)
	mru, noteMRU = one(s.MRU, s.MRUSet)
	return
}

// AutoMTU is max-mtu auto: the parent's MTU minus 8, capped at 1500, as the plugin clamps.
func AutoMTU(parent int) int {
	m := parent - 8
	if m > 1500 {
		m = 1500
	}
	if m < 576 {
		m = 576
	}
	return m
}

// Args is pppd's whole argument list for a dial: the fixed flags, the row's, the MTU, the
// device and its plugin. The password's fd is 3.
func Args(s *Spec, runDir, hookSocket string, mtu, mru int, device []string, password bool) []string {
	a := fixedOpts(s, runDir, hookSocket)
	a = append(a, s.Opts...)
	a = append(a, "mtu", strconv.Itoa(mtu), "mru", strconv.Itoa(mru))
	if password {
		a = append(a, "plugin", "passwordfd.so", "passwordfd", "3")
	}
	return append(a, device...)
}
