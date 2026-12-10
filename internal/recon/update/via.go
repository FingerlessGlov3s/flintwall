package update

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/recon/ra"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/routing"
)

// UpdaterUID is the fixed uid of the image's flintwall-update user (image/build/build-rootfs.sh):
// fw-update download and the network half of a check run as it, with no capabilities, so a rule that
// names it matches the updater's traffic and nothing else (A-1394).
const UpdaterUID = 994

// The updater's rules. The preferences are the updater's own band, the lowest, ahead of every band the interface and
// route code owns, so nothing of theirs can take the updater's packets first.
const (
	viaPrefBlocker = routing.UpdaterPrefLo
	viaPrefBase    = routing.UpdaterPrefLo + 1
	viaMaxTable    = 8
	// ViaTable is the nftables table the interface half lives in.
	ViaTableName = "flintwall_update"
	viaChain     = "out"
)

// ViaTable is a routing table the updater may use.
type ViaTable struct {
	ID   uint32
	Name string
}

// Via is download-via, resolved: the routing tables the updater's lookups are limited to, and the
// interfaces its packets may leave by. Empty is any route.
type Via struct {
	Tables []ViaTable
	Ifaces []string
	// Bad lists items that name no table or are not an interface name. They make the updater's traffic
	// unreachable, never unrestricted.
	Bad []string
}

// Empty says nothing is restricted.
func (v Via) Empty() bool { return len(v.Tables) == 0 && len(v.Ifaces) == 0 && len(v.Bad) == 0 }

var ifaceRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,14}$`)

// ParseVia resolves download-via's items against the config. An item is table:<name> (a
// /routing/table row, or main, local or default) or an interface name.
func ParseVia(items []string, e *schema.Effective) Via {
	var v Via
	for _, it := range items {
		if ref, ok := strings.CutPrefix(it, "table:"); ok {
			id, name := uint32(0), ref
			found := false
			if e != nil {
				var n uint32
				if n, name, found = ra.TableNumber(e, ref); found {
					id = n
				}
			}
			if !found {
				v.Bad = append(v.Bad, it)
				continue
			}
			if !slices.ContainsFunc(v.Tables, func(t ViaTable) bool { return t.ID == id }) {
				v.Tables = append(v.Tables, ViaTable{ID: id, Name: name})
			}
			continue
		}
		if !ifaceRe.MatchString(it) {
			v.Bad = append(v.Bad, it)
			continue
		}
		if !slices.Contains(v.Ifaces, it) {
			v.Ifaces = append(v.Ifaces, it)
		}
	}
	if len(v.Tables) > viaMaxTable {
		v.Bad = append(v.Bad, fmt.Sprintf("more than %d tables", viaMaxTable))
		v.Tables = v.Tables[:viaMaxTable]
	}
	slices.Sort(v.Ifaces)
	return v
}

// Lines is what the kernel must hold for v, one line a rule, in a form the kernel's own listing
// parses back to, so the wanted state and the read-back are compared as the same text.
func (v Via) Lines() []string {
	var out []string
	if len(v.Tables) > 0 || len(v.Bad) > 0 {
		for _, fam := range []int{4, 6} {
			for i, t := range v.Tables {
				out = append(out, fmt.Sprintf("ip%d rule %d lookup %d", fam, viaPrefBase+i, t.ID))
			}
			// The updater's traffic stops here: never on to main.
			out = append(out, fmt.Sprintf("ip%d rule %d unreachable", fam, viaPrefBase+len(v.Tables)))
		}
	}
	if len(v.Ifaces) > 0 || len(v.Bad) > 0 {
		out = append(out, "nft oif "+strings.Join(v.Ifaces, ","))
	}
	return out
}

// nftScript replaces the table whole, so there is never a time the chain is half there. Loopback is
// always allowed: the box's own resolver, and a proxy on it, are the updater's neighbours.
func (v Via) nftScript() string {
	set := make([]string, 0, len(v.Ifaces))
	for _, i := range v.Ifaces {
		set = append(set, strconv.Quote(i))
	}
	var b strings.Builder
	fmt.Fprintf(&b, "add table inet %s\ndelete table inet %s\n", ViaTableName, ViaTableName)
	if len(v.Ifaces) == 0 && len(v.Bad) == 0 {
		return b.String()
	}
	fmt.Fprintf(&b, "table inet %s {\n\tchain %s {\n\t\ttype filter hook output priority -10; policy accept;\n", ViaTableName, viaChain)
	fmt.Fprintf(&b, "\t\tmeta skuid %d oifname \"lo\" accept\n", UpdaterUID)
	if len(set) == 0 {
		fmt.Fprintf(&b, "\t\tmeta skuid %d counter drop\n", UpdaterUID)
	} else {
		fmt.Fprintf(&b, "\t\tmeta skuid %d oifname != { %s } counter drop\n", UpdaterUID, strings.Join(set, ", "))
	}
	b.WriteString("\t}\n}\n")
	return b.String()
}

var (
	ruleLineRe = regexp.MustCompile(`^(\d+):\s+from all uidrange (\d+)-(\d+)\s+(lookup (\S+)|unreachable)\s*$`)
	// nft prints a set of one as the bare name: oifname != "wan2".
	oifSetRe = regexp.MustCompile(`oifname != (?:\{ ([^}]*) \}|("[^"]*"))`)
)

// parseRules reads `ip -N rule show` for the updater's rules, in Lines' form.
func parseRules(fam int, listing string, tableByName func(string) (uint32, bool)) []string {
	var out []string
	for _, l := range strings.Split(listing, "\n") {
		m := ruleLineRe.FindStringSubmatch(strings.TrimSpace(l))
		if m == nil || m[2] != strconv.Itoa(UpdaterUID) || m[3] != strconv.Itoa(UpdaterUID) {
			continue
		}
		if m[4] == "unreachable" {
			out = append(out, fmt.Sprintf("ip%d rule %s unreachable", fam, m[1]))
			continue
		}
		id, err := strconv.ParseUint(m[5], 10, 32)
		if err != nil {
			n, ok := tableByName(m[5])
			if !ok {
				out = append(out, fmt.Sprintf("ip%d rule %s lookup %s", fam, m[1], m[5]))
				continue
			}
			id = uint64(n)
		}
		out = append(out, fmt.Sprintf("ip%d rule %s lookup %d", fam, m[1], id))
	}
	return out
}

// parseNft reads `nft list table inet flintwall_update` into Lines' form.
func parseNft(listing string) []string {
	if !strings.Contains(listing, "chain "+viaChain) {
		return nil
	}
	m := oifSetRe.FindStringSubmatch(listing)
	if m == nil {
		// A drop for all of the updater's traffic: a Bad item.
		return []string{"nft oif "}
	}
	list := m[1]
	if list == "" {
		list = m[2]
	}
	var ifs []string
	for _, x := range strings.Split(list, ",") {
		x = strings.Trim(strings.TrimSpace(x), `"`)
		if x != "" {
			ifs = append(ifs, x)
		}
	}
	slices.Sort(ifs)
	return []string{"nft oif " + strings.Join(ifs, ",")}
}

var wellKnownTables = map[string]uint32{"main": 254, "local": 255, "default": 253, "unspec": 0}

// readVia reads back what the kernel holds of the updater's rules.
func (s *Subsystem) readVia(ctx context.Context) ([]string, error) {
	var out []string
	for _, fam := range []int{4, 6} {
		o, e, err := s.o.Net(ctx, "ip", fmt.Sprintf("-%d", fam), "rule", "show")
		if err != nil {
			return nil, fmt.Errorf("ip -%d rule show: %s", fam, errText(e, err))
		}
		out = append(out, parseRules(fam, string(o), func(n string) (uint32, bool) { v, ok := wellKnownTables[n]; return v, ok })...)
	}
	o, e, err := s.o.Net(ctx, "nft", "list", "table", "inet", ViaTableName)
	switch {
	case err == nil:
		out = append(out, parseNft(string(o))...)
	case strings.Contains(string(e), "No such file") || strings.Contains(string(e), "does not exist"):
	default:
		return nil, fmt.Errorf("nft list table: %s", errText(e, err))
	}
	return out, nil
}

func errText(e []byte, err error) string {
	if t := strings.TrimSpace(string(e)); t != "" {
		return t
	}
	return err.Error()
}

// applyVia makes the kernel hold v: the updater's old rules out, the new in, and the nftables table
// replaced whole. An interrupted run leaves rules that Actual reads back and Plan puts right.
//
// The updater's packets are never without a rule that stops them: a blocking rule, ahead of
// every other, goes in first and comes out last, so while the old rules go and the new come in
// nothing the updater sends falls through to the main table. An interrupted run leaves the blocker,
// which is the safe way to fail.
//
// A setting that restricts by interface has its nftables table loaded before the rules are touched
// A change from tables only to interfaces only removes every rule of the updater's, and with
// the table loaded last, its packets followed the main table in between. With the table first, the
// drop is there before the last rule goes; the table the old setting left, if any, only drops more
// until the replacement is in. A setting with no interface has its table replaced last, as before.
func (s *Subsystem) applyVia(ctx context.Context, v Via) error {
	loaded := false
	loadTable := func() error {
		if _, e, err := s.o.NetStdin(ctx, v.nftScript(), "nft", "-f", "-"); err != nil {
			return fmt.Errorf("nft: %s", errText(e, err))
		}
		loaded = true
		return nil
	}
	if len(v.Ifaces) > 0 {
		if err := loadTable(); err != nil {
			return err
		}
	}
	for _, fam := range []int{4, 6} {
		uid := fmt.Sprintf("%d-%d", UpdaterUID, UpdaterUID)
		ip := func(args ...string) ([]byte, error) {
			_, e, err := s.o.Net(ctx, "ip", append([]string{fmt.Sprintf("-%d", fam)}, args...)...)
			if err != nil {
				return e, err
			}
			return nil, nil
		}
		if len(v.Tables) == 0 && len(v.Bad) == 0 {
			// Nothing is to be held: everything of the updater's goes, the blocker with it.
			for i := 0; i < 64; i++ {
				if e, err := ip("rule", "del", "uidrange", uid); err != nil {
					if i == 0 || noSuchRule(e) {
						break
					}
					return fmt.Errorf("ip -%d rule del: %s", fam, errText(e, err))
				}
			}
			continue
		}
		blocker := strconv.Itoa(viaPrefBlocker)
		if e, err := ip("rule", "add", "uidrange", uid, "unreachable", "pref", blocker); err != nil && !strings.Contains(string(e), "File exists") {
			return fmt.Errorf("ip -%d rule add unreachable: %s", fam, errText(e, err))
		}
		// The old rules, each by its preference, the blocker excepted.
		o, e, err := s.o.Net(ctx, "ip", fmt.Sprintf("-%d", fam), "rule", "show")
		if err != nil {
			return fmt.Errorf("ip -%d rule show: %s", fam, errText(e, err))
		}
		for _, l := range strings.Split(string(o), "\n") {
			m := ruleLineRe.FindStringSubmatch(strings.TrimSpace(l))
			if m == nil || m[2] != strconv.Itoa(UpdaterUID) || m[3] != strconv.Itoa(UpdaterUID) || m[1] == blocker {
				continue
			}
			if e, err := ip("rule", "del", "uidrange", uid, "pref", m[1]); err != nil && !noSuchRule(e) {
				return fmt.Errorf("ip -%d rule del: %s", fam, errText(e, err))
			}
		}
		for i, t := range v.Tables {
			if e, err := ip("rule", "add", "uidrange", uid, "lookup", strconv.FormatUint(uint64(t.ID), 10), "pref", strconv.Itoa(viaPrefBase+i)); err != nil {
				return fmt.Errorf("ip -%d rule add lookup %s: %s", fam, t.Name, errText(e, err))
			}
		}
		if e, err := ip("rule", "add", "uidrange", uid, "unreachable", "pref", strconv.Itoa(viaPrefBase+len(v.Tables))); err != nil {
			return fmt.Errorf("ip -%d rule add unreachable: %s", fam, errText(e, err))
		}
		if e, err := ip("rule", "del", "uidrange", uid, "pref", blocker); err != nil && !noSuchRule(e) {
			return fmt.Errorf("ip -%d rule del: %s", fam, errText(e, err))
		}
	}
	if loaded {
		return nil
	}
	return loadTable()
}

func noSuchRule(e []byte) bool {
	return strings.Contains(string(e), "No such") || strings.Contains(string(e), "RTNETLINK answers: No such file")
}

// Answer is the kernel's reply to "which way would the updater's packet go" for one address.
type Answer struct {
	Family  int
	Addr    netip.Addr
	Dev     string
	Via     string
	Table   string
	Error   string
	Allowed bool
	Why     string
}

func (a Answer) String() string {
	if a.Error != "" {
		return fmt.Sprintf("%s: %s", a.Addr, a.Error)
	}
	t := fmt.Sprintf("%s: dev %s", a.Addr, a.Dev)
	if a.Via != "" {
		t += " via " + a.Via
	}
	if a.Table != "" {
		t += " table " + a.Table
	}
	if !a.Allowed {
		t += " (not allowed: " + a.Why + ")"
	}
	return t
}

// askRoute is `ip route get <addr> uid 994`: the kernel's own answer for the updater, shown as it is.
func (s *Subsystem) askRoute(ctx context.Context, v Via, addr netip.Addr) Answer {
	fam := 4
	if addr.Is6() && !addr.Is4In6() {
		fam = 6
	}
	a := Answer{Family: fam, Addr: addr}
	o, e, err := s.o.Net(ctx, "ip", fmt.Sprintf("-%d", fam), "route", "get", addr.String(), "uid", strconv.Itoa(UpdaterUID))
	if err != nil {
		a.Error = strings.TrimPrefix(strings.TrimSpace(errText(e, err)), "RTNETLINK answers: ")
		a.Why = "no route"
		return a
	}
	f := strings.Fields(strings.SplitN(strings.TrimSpace(string(o)), "\n", 2)[0])
	for i := 0; i+1 < len(f); i++ {
		switch f[i] {
		case "dev":
			a.Dev = f[i+1]
		case "via":
			a.Via = f[i+1]
		case "table":
			a.Table = f[i+1]
		}
	}
	a.Allowed = true
	if len(v.Ifaces) > 0 && a.Dev != "lo" && !slices.Contains(v.Ifaces, a.Dev) {
		a.Allowed, a.Why = false, "download-via allows "+strings.Join(v.Ifaces, ", ")
	}
	if a.Dev == "" {
		a.Allowed, a.Why = false, "the kernel named no interface"
	}
	return a
}

// Desired for the rules rides on Settings; these are the recon methods that make them so.

// viaOps is Plan's work for the rules.
func viaPlan(want, got []string, v Via) []recon.Op {
	if slices.Equal(want, got) {
		return nil
	}
	kind := "update"
	switch {
	case len(want) == 0:
		kind = "remove"
	case len(got) == 0:
		kind = "create"
	}
	return []recon.Op{{Kind: kind, Object: "download-via", Detail: "the updater's rules: " + strings.Join(want, "; "), Impact: schema.Live, Data: v}}
}
