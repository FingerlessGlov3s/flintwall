package sshd

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
)

// matchMax is the most prefixes allowed-from's aliases put into sshd's Match. Past it, sshd's own
// Match is left out and an alarm says so, as the firewall's management row, which follows the
// alias's sets, still narrows: a Match line of a country's prefixes isn't what sshd is for.
const matchMax = 8192

// expandSources turns allowed-from or password-auth-from items into prefixes: an alias's name into
// what it holds now. ok is false when an alias would put more than matchMax into the Match.
func (s *Subsystem) expandSources(c *schema.Config, items []string) (out []string, ok bool) {
	for _, it := range items {
		if _, err := netip.ParsePrefix(it); err == nil {
			out = append(out, it)
			continue
		}
		if s.o.AliasPrefixes == nil {
			continue
		}
		out = append(out, s.o.AliasPrefixes(c, it)...)
	}
	return out, len(out) <= matchMax
}

// listenAddresses is listen-address with each interface's name replaced by its addresses now:
// global ones, and an IPv6 one only once duplicate address detection is done, as one still
// tentative can't be bound. A link-local address isn't bound, as it needs its interface named.
// A literal address the box can't bind now (not on it, and ip-nonlocal-bind off) is left out and
// named in absent, as sshd can't bind it, and one that binds nothing exits (A-954).
func (s *Subsystem) listenAddresses(items []string) (out, absent []string) {
	for _, it := range items {
		if a, err := netip.ParseAddr(it); err == nil {
			if s.o.HasAddr(a) {
				out = append(out, it)
			} else {
				absent = append(absent, it)
			}
			continue
		}
		look := s.o.InterfaceAddrs
		if look == nil {
			look = kernelAddrs
		}
		for _, a := range look(it) {
			out = append(out, a.String())
		}
	}
	return out, absent
}

// penalties is PerSourcePenalties as sshd_config(5) writes it: every keyword, so sshd -T shows what
// was set and nothing rests on OpenSSH's defaults moving under it (A-186).
func penalties(r schema.EffRow, invalidUser bool) string {
	if !r.Get("per-source-penalties").Bool() {
		return "no"
	}
	secs := func(f string) string {
		d, _ := schema.ParseDuration(r.Get(f).Str())
		return strconv.Itoa(int(d.Seconds())) + "s"
	}
	parts := []string{"crash:" + secs("penalty-crash"), "authfail:" + secs("penalty-authfail"), "noauth:" + secs("penalty-noauth")}
	// OpenSSH 10.3 added invaliduser. An older sshd refuses the whole line with it, so it's left
	// out there, and an invalid user counts as a failed login, as it did before.
	if invalidUser {
		parts = append(parts, "invaliduser:"+secs("penalty-invaliduser"))
	}
	parts = append(parts, "grace-exceeded:"+secs("penalty-grace-exceeded"),
		"refuseconnection:"+secs("penalty-refuseconnection"), "max:"+secs("penalty-max"), "min:"+secs("penalty-min"),
		"max-sources4:"+strconv.FormatInt(r.Get("penalty-max-sources4").Int(), 10), "max-sources6:"+strconv.FormatInt(r.Get("penalty-max-sources6").Int(), 10),
		"overflow:"+r.Get("penalty-overflow").Str())
	o6 := r.Get("penalty-overflow6").Str()
	if o6 == "" {
		o6 = r.Get("penalty-overflow").Str()
	}
	return strings.Join(append(parts, "overflow6:"+o6), " ")
}

// penaltyLog reads what sshd's log says about penalties: each source it penalised, the latest
// first and once each, and how many connections it dropped for one. sshd has no other way to
// tell, on Linux: its table is shown only on SIGINFO, which Linux hasn't got.
func penaltyLog(path string) (sources []string, drops int) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0
	}
	defer f.Close()
	// The end of the log is what's current: the last 1 MiB of it.
	if st, err := f.Stat(); err == nil && st.Size() > 1<<20 {
		f.Seek(st.Size()-1<<20, 0)
	}
	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		l := sc.Text()
		// flintwall-logd's disk files are a JSON object a line, whose message is sshd's text.
		if strings.HasPrefix(l, "{") {
			var e struct {
				Program string `json:"program"`
				Message string `json:"message"`
			}
			if json.Unmarshal([]byte(l), &e) != nil || !strings.HasPrefix(e.Program, "sshd") {
				continue
			}
			l = e.Message
		}
		if strings.Contains(l, "drop connection #") && strings.Contains(l, " penalty: ") {
			drops++
		}
		if i := strings.Index(l, "srclimit_penalise: "); i >= 0 {
			lines = append(lines, l[i+len("srclimit_penalise: "):])
		}
	}
	seen := map[string]bool{}
	for i := len(lines) - 1; i >= 0; i-- {
		// "ipv4: new 192.0.2.10/32 active penalty of 5.000 seconds for penalty: <why>"
		f := strings.Fields(lines[i])
		if len(f) < 3 || seen[f[2]] {
			continue
		}
		seen[f[2]] = true
		sources = append(sources, f[2]+": "+strings.Join(f[3:], " "))
		if len(sources) == 32 {
			break
		}
	}
	return sources, drops
}

// loopbacks are what sshd binds when listen-address has nothing yet: running, and reachable
// from nowhere.
func loopbacks(family string) []string {
	switch family {
	case "inet":
		return []string{"127.0.0.1"}
	case "inet6":
		return []string{"::1"}
	}
	return []string{"127.0.0.1", "::1"}
}

// Alerts implements recon.Alerter: what the config can't do as asked, and sshd not running though
// disabled=no, with why its last start failed (A-953).
func (s *Subsystem) Alerts(_ context.Context, st recon.State) []recon.Alert {
	d, ok := st.(State)
	if !ok {
		return nil
	}
	out := append([]recon.Alert(nil), d.Alerts...)
	if d.Model.Enabled && s.starts() && s.pid() == 0 {
		s.mu.Lock()
		why := s.startErr
		s.mu.Unlock()
		detail := "sshd isn't running, though /system/service/ssh disabled=no"
		if why != "" {
			detail += ": its last start failed: " + why
		} else {
			detail += ": the next pass starts it"
		}
		out = append(out, recon.Alert{Kind: "sshd-not-running", Detail: detail})
	}
	return out
}

// RangePrefixes is the fewest prefixes covering a range, both ends in it.
func RangePrefixes(first, last netip.Addr) []netip.Prefix {
	var out []netip.Prefix
	for first.IsValid() && !last.Less(first) {
		bits := first.BitLen()
		// The widest prefix that starts at first and doesn't pass last.
		for bits > 0 {
			p := netip.PrefixFrom(first, bits-1).Masked()
			if p.Addr() != first || prefixLast(p).Compare(last) > 0 {
				break
			}
			bits--
		}
		p := netip.PrefixFrom(first, bits)
		out = append(out, p)
		end := prefixLast(p)
		if end == last {
			break
		}
		first = end.Next()
	}
	return out
}

func prefixLast(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// kernelAddrs are an interface's addresses from the kernel, without the tentative and the
// link-local.
func kernelAddrs(name string) []netip.Addr {
	var out []netip.Addr
	for _, p := range kernelPrefixes(name) {
		out = append(out, p.Addr())
	}
	return out
}

// kernelPrefixes is kernelAddrs with each address's prefix length.
func kernelPrefixes(name string) []netip.Prefix { return kernelPrefixesOf(name, false) }

// kernelLinkLocal is an interface's link-local addresses from the kernel (IPv6 fe80::/10 and IPv4
// 169.254/16), without the tentative, and without a zone.
func kernelLinkLocal(name string) []netip.Addr {
	var out []netip.Addr
	for _, p := range kernelPrefixesOf(name, true) {
		out = append(out, p.Addr())
	}
	return out
}

// kernelPrefixesOf is an interface's prefixes, the link-local ones alone when linkLocal, and the
// others when not. A tentative IPv6 address is never one.
func kernelPrefixesOf(name string, linkLocal bool) []netip.Prefix {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return nil
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return nil
	}
	tentative := tentativeV6(name)
	var out []netip.Prefix
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(ipn.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		if ip.IsLinkLocalUnicast() != linkLocal || tentative[ip] {
			continue
		}
		if p, ok := withMask(ip, ipn.Mask); ok {
			out = append(out, p)
		}
	}
	return out
}

// withMask is the address with its mask's length. An IPv4 address can come with a 16-byte mask, whose
// length counts the 96 bits of the IPv4-mapped prefix.
func withMask(ip netip.Addr, m net.IPMask) (netip.Prefix, bool) {
	ones, bits := m.Size()
	if bits == 0 {
		return netip.Prefix{}, false
	}
	if ip.Is4() && bits == 128 {
		ones -= 96
	}
	if ones < 0 || ones > ip.BitLen() {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(ip, ones), true
}

// tentativeV6 reads /proc/net/if_inet6, whose fifth column is the address's flags: 0x40 is
// IFA_F_TENTATIVE, and 0x08 IFA_F_DADFAILED, which can't be bound either.
func tentativeV6(name string) map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	f, err := os.Open("/proc/net/if_inet6")
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fl := strings.Fields(sc.Text())
		if len(fl) != 6 || fl[5] != name {
			continue
		}
		raw, err := hex.DecodeString(fl[0])
		flags, err2 := strconv.ParseUint(fl[4], 16, 32)
		if err != nil || err2 != nil || len(raw) != 16 {
			continue
		}
		if flags&0x48 != 0 {
			out[netip.AddrFrom16([16]byte(raw))] = true
		}
	}
	return out
}
