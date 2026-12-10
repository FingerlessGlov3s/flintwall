package services

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/liveaddr"
)

// Paths of NTP's objects.
const (
	NTPClientPath = "/system/ntp/client"
	NTPSourcePath = "/system/ntp/client/server"
	NTPServerPath = "/system/ntp/server"
	// CertPath is /system/certificate, which NTS takes its certificates from.
	CertPath = "/system/certificate"
)

// Decimal is a number with a fraction, kept as text so it is written as it was read, between a
// lowest and a highest value.
func Decimal(min, max float64) schema.StringType {
	return schema.Canonical(16, func(in string) (string, error) {
		v, err := strconv.ParseFloat(strings.TrimSpace(in), 64)
		if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < min || v > max {
			return "", fmt.Errorf("must be a number from %s to %s", strconv.FormatFloat(min, 'f', -1, 64), strconv.FormatFloat(max, 'f', -1, 64))
		}
		return strconv.FormatFloat(v, 'f', -1, 64), nil
	}).WithSample("10")
}

// NTPKeyTypes are the hashes and ciphers chronyd's key file takes for a source's symmetric key.
var NTPKeyTypes = []string{"SHA256", "SHA384", "SHA512", "SHA3-256", "SHA3-384", "SHA3-512", "AES128", "AES256", "SHA1", "MD5"}

// ntpKeySecret is a source's shared secret, which goes into a line of chronyd's key file.
var ntpKeySecret = schema.SecretType{Check: CheckNTPKey}

// CheckNTPKey is the rule for a source's secret, and the writer applies it again to what it reads back:
// a word with no whitespace or control character, so it can't end the key file's line or start a new
// one, or HEX: and an even number of hexadecimal digits.
func CheckNTPKey(p []byte) error {
	if len(p) == 0 || len(p) > 256 {
		return errors.New("must be 1 to 256 characters")
	}
	for _, r := range string(p) {
		if r <= 0x20 || r == 0x7f || unicode.IsSpace(r) {
			return errors.New("can't hold whitespace or a control character, as the key file is read word by word")
		}
	}
	if h, ok := ntpKeyHex(string(p)); ok {
		if h == "" || len(h)%2 != 0 || strings.Trim(strings.ToLower(h), "0123456789abcdef") != "" {
			return errors.New("HEX: has to be followed by an even number of hexadecimal digits")
		}
	}
	return nil
}

// ntpKeyHex and ntpKeyASCII read the two prefixes of chronyd's key file: "HEX:" starts a key written in
// hexadecimal and "ASCII:" a key that is the text after it. Both are matched in capitals only: chronyd 4.8,
// read in the lab, takes "hex:" and "Ascii:" as plain text.
func ntpKeyHex(s string) (string, bool) { return strings.CutPrefix(s, "HEX:") }

func ntpKeyASCII(s string) (string, bool) { return strings.CutPrefix(s, "ASCII:") }

// NTPKeyLength is chronyd's rule for the length of a key of an AES type, which it checks when it reads
// the key file and refuses the key with "Invalid length": AES128 takes 16 bytes and AES256 32, as that
// many characters or as HEX: and twice as many hexadecimal digits. The hashes take any length. The
// message never quotes the key.
func NTPKeyLength(typ string, plain []byte) error {
	want := map[string]int{"AES128": 16, "AES256": 32}[typ]
	if want == 0 {
		return nil
	}
	n := len(plain)
	if h, ok := ntpKeyHex(string(plain)); ok {
		n = len(h) / 2
	} else if a, ok := ntpKeyASCII(string(plain)); ok {
		n = len(a)
	}
	if n != want {
		return fmt.Errorf("a %s key is %d bytes, as %d characters or as HEX: and %d hexadecimal digits, and this one is %d bytes", typ, want, want, want*2, n)
	}
	return nil
}

// ntpKeyRule is the source's secret rule: the key's length against its type (E-NTP-13).
func ntpKeyRule(r schema.Row, field string, plain []byte) (string, string, error) {
	if field != "key" {
		return "", "", nil
	}
	if err := NTPKeyLength(keyType(r), plain); err != nil {
		return "E-NTP-13", "key-length", err
	}
	return "", "", nil
}

// keyType is a source's key type, with the default for a row that leaves it out.
func keyType(r schema.Row) string {
	if t := r.Get("key-type").Str(); t != "" {
		return t
	}
	return "SHA256"
}

// NTPClient is time synchronisation.
var NTPClient = schema.Object{
	Path: NTPClientPath, Title: "NTP client", Kind: schema.Singleton,
	Help: "Time synchronisation by chronyd. There's no default source: with none, chronyd doesn't run unless the server is on, and an alarm says so.",
	Fields: []schema.Field{
		f("disabled", schema.Bool, false, restart, general, "Keep the configuration, but don't run it. yes stops the clock being synchronised from the sources."),
		f("makestep-threshold", schema.Duration(0, 365*24*time.Hour), "1s", restart, general, "An offset larger than this is stepped rather than slewed, for the first makestep-limit updates."),
		f("makestep-limit", schema.Int(-1, 1000000), 3, restart, general, "Updates during which a step is allowed. -1 is always."),
		f("rtcsync", schema.Bool, true, restart, general, "The kernel copies the time to the RTC every 11 minutes."),
		f("authselectmode", schema.Enum("require", "prefer", "mix", "ignore"), "mix", restart, general, "How authenticated and plain sources mix. prefer leaves plain sources out while an authenticated one, by NTS or by a key, is usable."),
		f("nocerttimecheck", schema.Int(0, 100), 1, restart, general, "Clock updates before an NTS certificate's dates are checked, for a box with no RTC."),
		f("trusted-certs", schema.Set(schema.Ref(CertPath), 16), nil, restart, general, "Trusted /system/certificate rows NTS servers' certificates are checked against, beside the system's CAs: for a server with a private CA."),
		f("nosystemcert", schema.Bool, false, restart, general, "Trust only trusted-certs, not the system's CAs, for NTS."),
		f("nts-refresh", schema.Duration(time.Hour, 365*24*time.Hour), "28d", restart, general, "How often each NTS source's keys are agreed again by NTS-KE."),
		f("minsources", schema.Int(1, 16), 1, restart, general, "Sources that have to agree before the clock is adjusted. Above 1, one bad source can't steer it alone."),
		f("maxdistance", schema.Int(1, 100).In("s"), 3, restart, general, "The largest root distance, in seconds, a source may have and still be used."),
		f("maxchange-offset", schema.Duration(time.Millisecond, 365*24*time.Hour), nil, restart, general, "Refuse a clock update that would move the clock by more than this, once maxchange-start updates have happened: one source that goes wrong can't carry the clock a long way. Empty is off. chronyd exits after maxchange-ignore refusals, and is started again."),
		f("maxchange-start", schema.Int(0, 1000000), 1, restart, general, "Clock updates after chronyd starts before maxchange-offset applies, so the first correction of a clock that is far out is allowed."),
		f("maxchange-ignore", schema.Int(0, 1000), 1, restart, general, "Updates larger than maxchange-offset to ignore, before chronyd exits."),
		f("maxclockerror", Decimal(0, 1000), "1", restart, general, "The most the system clock's frequency may be out, in parts per million, as chronyd assumes it when it weighs the sources."),
		f("leapsecmode", schema.Enum("system", "step", "slew", "ignore"), "system", restart, general, "How a leap second is handled: system leaves it to the kernel, step makes a step at the leap, slew spreads it over about 12 seconds, and ignore leaves the clock to be corrected afterwards."),
		f("dscp", schema.Int(0, 63), 0, restart, general, "The DSCP value of the NTP packets the box sends, as a number."),
		f("refresh", schema.Duration(time.Minute, 365*24*time.Hour), "14d", restart, general, "How often names of sources are looked up again for an address that changed."),
		f("acquisition-port", schema.Int(1, 65535), nil, restart, general, "The source port the box sends NTP requests from. Empty is one chosen at random for each, which a firewall in the way may not like."),
		f("acquisition-device", schema.IfName, nil, restart, general, "Send the box's own NTP requests through this interface alone."),
		f("source-address", schema.Set(schema.IP, 2), nil, restart, general, "The address the box's NTP requests come from, one of each family. Empty lets the route choose."),
		f("hwtimestamp", schema.List(schema.IfName, 16), nil, restart, general, "Interfaces whose network card timestamps NTP packets itself, which is more exact. A card that can't makes chronyd refuse to start."),
	},
	Status: []schema.StatusField{
		st("status", schema.StateWords("synchronised=ok,unsynchronised=error,stopped=off,no-source=error"), "synchronised, unsynchronised, stopped or no-source. Left out when it could not be read."),
		st("synced-server", anyStr, "The source the clock follows."),
		st("stratum", anyStr, "The clock's stratum."),
		st("offset", anyStr, "Seconds from true time now."),
		st("last-offset", anyStr, "The last update's offset."),
		st("rms-offset", anyStr, "The long-term average offset."),
		st("frequency", anyStr, "ppm the clock runs fast or slow."),
		st("leap-status", anyStr, "Normal, Insert second, Delete second or Not synchronised."),
		st("skew", anyStr, "ppm, the frequency's error bound."),
		st("root-delay", anyStr, "To the stratum 1 at the root."),
		st("root-dispersion", anyStr, "Error accumulated to the root."),
		st("update-interval", anyStr, "Seconds between the last two updates."),
		st("sources", anyList, "Each source as chronyd has it."),
		st("activity", anyStr, "Sources online, offline, in a burst, and unresolved."),
		st("clock-steps", anyStr, "Changes of more than half a second, and the last."),
	},
	Actions: []schema.Action{
		{Name: "step-now", Impact: schema.ImpactDisrupts, Scope: schema.ScopeObject, Help: "Step the clock to the sources' time now, chronyc makestep."},
	},
	Validate: func(c *schema.RowCheck) {
		if c.Get("disabled").Bool() {
			return
		}
		var fam [2]int
		for _, a := range strs(c.Get("source-address")) {
			if ad, err := netip.ParseAddr(a); err == nil && ad.Unmap().Is4() {
				fam[0]++
			} else {
				fam[1]++
			}
		}
		if fam[0] > 1 || fam[1] > 1 {
			c.Error("E-NTP-6", "source-address", "one-per-family", "chrony takes one source address of each family")
		}
		if !c.Get("maxchange-offset").IsZero() {
			c.Warn("W-NTP-11", "maxchange-offset", "exits", "chronyd exits when a source moves the clock by more than maxchange-offset more often than maxchange-ignore allows, and is started again, with the clock as it was")
		}
		var srcs []schema.Row
		for _, r := range c.Config.Rows(NTPSourcePath) {
			if !r.Get("disabled").Bool() {
				srcs = append(srcs, r)
			}
		}
		if len(srcs) == 0 {
			c.Notice("N-NTP-1", "disabled", "no-source", "no source: the clock runs free, and DNSSEC, NTS and certificates can fail with it. The ntp-no-source alarm stays up until there is one")
			return
		}
		named, nts, authed := 0, false, false
		for _, r := range srcs {
			if _, err := netip.ParseAddr(r.Get("address").Str()); err != nil {
				named++
			}
			nts = nts || r.Get("nts").Bool()
			authed = authed || r.Get("nts").Bool() || !r.Get("key-id").IsZero()
		}
		if named == len(srcs) {
			c.Warn("W-NTP-3", "disabled", "names-only", "every source is a name: one by address lets the clock start with no working DNS")
		}
		if nts && c.Get("nocerttimecheck").Int() == 0 {
			c.Warn("W-NTP-2", "nocerttimecheck", "no-rtc", "with nocerttimecheck=0, a box with no RTC can't check an NTS server's certificate before its clock is set")
		}
		if authed && c.Get("authselectmode").Str() == "mix" {
			c.Warn("W-NTP-4", "authselectmode", "mix", "with an authenticated source and authselectmode=mix, a plain source can still steer the clock: prefer stops that")
		}
	},
}

// NTPSource is one source.
var NTPSource = schema.Object{
	Path: NTPSourcePath, Title: "NTP sources", Kind: schema.Collection, Key: "address",
	Help: "One server or pool. Changes reload chronyd's sources, with no restart.",
	Fields: []schema.Field{
		req("address", schema.HostOrIP, live, general, "The server or pool: a host name, looked up again as needed, or an address."),
		f("pool", schema.Bool, false, live, general, "A pool: a name standing for several servers."),
		f("iburst", schema.Bool, true, live, general, "Send four quick polls when the source first becomes reachable, so the clock settles in seconds rather than minutes."),
		f("minpoll", schema.Int(-7, 24), 6, live, general, "The shortest poll, as a power of 2 seconds."),
		f("maxpoll", schema.Int(-7, 24), 10, live, general, "The longest poll, as a power of 2 seconds."),
		f("nts", schema.Bool, false, live, general, "Authenticate this source with Network Time Security: a key exchange on ntsport, then signed packets. The server's certificate is checked, so the clock must be roughly right first."),
		f("ntsport", schema.Int(1, 65535), 4460, live, general, "The server's NTS-KE port."),
		f("key-id", schema.Int(1, 4294967295), nil, live, "Authentication", "Authenticate this source with a symmetric key the server also has: the key's number, which the server's key file gives it. Set with key-type and key. Not with nts."),
		f("key-type", schema.Enum(NTPKeyTypes...), "SHA256", live, "Authentication", "The key's hash or cipher: the one the server's key file names for this number. MD5 and SHA1 are old, and offered only for a server that has nothing else."),
		f("key", ntpKeySecret, nil, live, "Authentication", "The shared secret, as the server's key file has it: text with no spaces, or HEX: and the key in hexadecimal (ASCII: and text is the same as plain text, and the prefix is not counted in the key's length; both prefixes are in capitals, and any other case is plain text). AES128 needs 16 bytes and AES256 32. Write-only: it is never shown again, and is written to a file only chronyd's user can read."),
		f("trusted-certs", schema.Set(schema.Ref(CertPath), 16), nil, live, general, "Trusted /system/certificate rows this NTS source's certificate is checked against, alone: a set of its own, with no system CA in it. Changing the certificates of a source that has a set already starts its key exchange again and leaves chronyd running; the first source to get a set, or the last to lose its, restarts chronyd."),
		f("prefer", schema.Bool, false, live, general, "Prefer this source when several agree equally well."),
		f("family", schema.Enum("any", "ipv4", "ipv6"), "any", live, general, "Use only the IPv4 or the IPv6 address of the name. The box looks the name up itself, as chronyd can't be told, and gives chronyd the address, so it is looked up again at every commit and every refresh, and a name with no address of that family has no source until it has."),
		f("noselect", schema.Bool, false, live, general, "Measured and shown, but never used to set the clock."),
		f("trust", schema.Bool, false, live, general, "Trust this source: other sources that disagree with it are discarded as falsetickers. Use only for a source you control."),
		f("require", schema.Bool, false, live, general, "The clock is adjusted only while this source agrees."),
		f("xleave", schema.Bool, false, live, general, "Use interleaved mode, which is more accurate against a server that supports it."),
		f("port", schema.Int(1, 65535), 123, live, general, "The server's NTP port."),
		f("version", schema.Int(1, 4), 4, live, general, "The NTP version sent. Lower only for an old server."),
		f("minstratum", schema.Int(0, 16), 0, live, general, "Treat the server as at least this stratum."),
		f("maxdelay", schema.Duration(time.Millisecond, time.Minute), nil, live, general, "Drop samples with a round trip longer than this. Empty is chrony's own, 3 s."),
		f("maxsources", schema.Int(1, 16), 4, live, general, "A pool's servers in use at once."),
		f("disabled", schema.Bool, false, live, general, "Keep the source, and leave it out."),
	},
	Status: []schema.StatusField{
		st("state", anyList, "Each of the row's sources as chronyd selects it."),
		st("address", schema.List(schema.LinkIP, 64), "What the name resolved to."),
		st("stratum", anyList, "Each source's stratum: its distance from a reference clock."),
		st("poll", anyList, "Each source's current poll interval, as a power of 2 seconds."),
		st("reach", anyList, "The last eight polls, in octal."),
		st("last-rx", anyList, "Seconds since the last good sample."),
		st("offset", anyList, "Each source's last sample's offset from the box's clock, in seconds."),
		st("std-dev", anyList, "The spread of each source's recent samples, in seconds. Lower is steadier."),
		st("nts-state", anyList, "Each NTS source's key exchange and cookie state, from chronyc authdata."),
		st("authentication", anyList, "How each source is authenticated, from chronyc authdata: NTS, a symmetric key with its number and type, or none."),
		st("selection-state", anyList, "The letter chronyd gives each source's place in its selection: for example * is the one the clock follows, + is combined, - is not combined, x is a falseticker and ? is unusable."),
		st("selection-reason", anyList, "Why a source isn't used, in words."),
		st("local-address", anyList, "The local address each source is polled from."),
		st("leap-status", anyList, "The leap second warning each source last sent."),
		st("authenticated", anyList, "Whether each source's last packet was authenticated."),
		st("interleaved", anyList, "Whether each source is polled in interleaved mode."),
		st("ntp-tests", anyList, "Which of chronyd's packet tests each source's last packet passed."),
		st("rx-count", anyList, "Packets received from each source: total, valid and good."),
	},
	SecretRule: ntpKeyRule,
	Validate: func(c *schema.RowCheck) {
		if c.Get("minpoll").Int() > c.Get("maxpoll").Int() {
			c.Error("E-NTP-2", "minpoll", "order", "minpoll is above maxpoll")
		}
		keyed := !c.Row.Get("key-id").IsZero() || !c.Row.Get("key").IsZero()
		if keyed && c.Get("nts").Bool() {
			c.Error("E-NTP-10", "key-id", "nts", "a source is authenticated by NTS or by a symmetric key, not both: turn nts off, or take the key off")
		}
		if keyed && (c.Row.Get("key-id").IsZero() || c.Row.Get("key").IsZero()) {
			c.Error("E-NTP-11", "key", "incomplete", "key-id and key go together: a key needs its number and its secret")
		}
		if !c.Row.Get("key-id").IsZero() {
			for _, o := range c.Config.Rows(NTPSourcePath) {
				if o.ID == c.Row.ID || o.Get("disabled").Bool() || o.Get("key-id") != c.Row.Get("key-id") {
					continue
				}
				if keyType(o) != keyType(c.Row) || o.Get("key").Str() != c.Row.Get("key").Str() {
					c.Error("E-NTP-12", "key-id", "shared-number", "source "+o.Get("address").Str()+" has the same key-id with another type or secret, and chronyd has one key to each number: use the same type and a named secret for both, or another number")
					break
				}
			}
		}
		if keyType(c.Row) == "MD5" && !c.Row.Get("key-id").IsZero() {
			c.Warn("W-NTP-13", "key-type", "md5", "MD5 is broken as a hash: use SHA256 or another unless the server offers nothing else")
		}
		if !c.Get("pool").Bool() && !c.Row.Get("maxsources").IsZero() {
			c.Error("E-NTP-3", "maxsources", "pool-only", "maxsources is for a pool")
		}
		if fam := c.Get("family").Str(); fam != "any" {
			if a, err := netip.ParseAddr(c.Get("address").Str()); err == nil && a.Unmap().Is4() != (fam == "ipv4") {
				c.Error("E-NTP-7", "family", "literal", "the address is "+map[bool]string{true: "IPv4", false: "IPv6"}[a.Unmap().Is4()]+", and family is "+fam)
			}
			if c.Get("nts").Bool() {
				c.Error("E-NTP-8", "family", "nts", "an NTS source is checked against the name chronyd is given, and family gives it an address: use family=any, or a name that has only that family's address")
			}
		}
		if _, err := netip.ParseAddr(c.Get("address").Str()); err == nil && c.Get("nts").Bool() {
			c.Warn("W-NTP-5", "address", "nts-literal", "an NTS server's certificate names it, so an address rarely matches")
		}
	},
}

// NTPServer is serving time.
var NTPServer = schema.Object{
	Path: NTPServerPath, Title: "NTP server", Kind: schema.Singleton,
	Help: "Serving time to named zones and prefixes. Nobody is served unless named.",
	Fields: []schema.Field{
		f("disabled", schema.Bool, true, restart, general, "Keep the configuration, but don't run it. Off by default: with this on, no time is served on port 123."),
		f("allowed-zones", schema.Set(schema.Ref("/firewall/zone"), 64), nil, live, general, "Zones whose interfaces' prefixes are served, from /ip/address at each commit."),
		f("allowed-networks", schema.Set(schema.Ref("/ip/dhcp-server/network"), 64), nil, live, general, "/ip/dhcp-server/network rows whose prefixes are served, so a network that is handed out time is also served it."),
		f("allowed-prefixes", schema.Set(schema.Prefix, 256), nil, live, general, "Prefixes whose clients are served time, besides the allowed zones' interfaces."),
		f("denied-prefixes", schema.Set(schema.Prefix, 256), nil, live, general, "Prefixes inside the served ones that are refused: the more specific rule wins, so a host or a subnet can be left out of a zone that is served."),
		f("listen-address", schema.Set(schema.IP, 2), nil, restart, general, "One address of each family. Empty is every address."),
		f("ratelimit-interval", schema.Int(-19, 12), 3, restart, general, "Each client's mean interval, as a power of 2 seconds."),
		f("ratelimit-burst", schema.Int(1, 255).In("packets"), 8, restart, general, "Packets a client may send in a burst."),
		f("ratelimit-leak", schema.Int(1, 4), 2, restart, general, "One packet in 2 to the power of this, of those over the rate limit, still gets an answer, so a client that is being limited can still tell. Higher answers fewer."),
		f("ratelimit-kod", schema.Int(0, 4), 0, restart, general, "One packet in 2 to the power of this, of those over the limit, gets a kiss-o'-death reply, telling a well-behaved client to slow down. 0 sends none."),
		f("client-log-limit", schema.Size(8192, 1<<30), 524288, restart, general, "Memory for the list of clients the rate limit counts. Past it, the oldest are forgotten, and a busy server counts fewer clients."),
		f("bind-device", schema.IfName, nil, restart, general, "Serve only on this interface, whatever the address."),
		f("local-distance", Decimal(0.001, 1000), "1", restart, general, "With local-clock, the root distance in seconds the local clock claims, over the other sources'."),
		f("local-orphan", schema.Bool, false, restart, general, "With local-clock, serve from the local clock only when no other server of this kind is reachable too, so several boxes agree on one."),
		f("local-clock", schema.Bool, false, restart, general, "Keep serving when the upstreams are lost, at local-stratum."),
		f("local-stratum", schema.Int(1, 15), 10, restart, general, "The stratum served from the local clock."),
		f("nts-server", schema.Bool, false, restart, general, "Serve NTS-KE, so clients can authenticate the time."),
		f("nts-certificate", schema.Or(schema.Ref(CertPath), "management"), "management", restart, general, "The certificate NTS-KE serves: management, the box CA's for the box's names, or a /system/certificate row with its key."),
		f("nts-port", schema.Int(1, 65535), 4460, restart, general, "The NTS-KE port, TCP."),
		f("nts-processes", schema.Int(0, 64), 1, restart, general, "NTS-KE helper processes. 0 serves NTS-KE in chronyd itself."),
		f("max-nts-connections", schema.Int(1, 100000), 100, restart, general, "NTS-KE connections open at once, in each process."),
		f("nts-rotate", schema.Duration(0, 365*24*time.Hour), "7d", restart, general, "How often the server's cookie keys change. 0s never."),
		f("nts-ratelimit-interval", schema.Int(-19, 12), 6, restart, general, "Each client's mean interval between NTS-KE connections, as a power of 2 seconds."),
		f("nts-ratelimit-burst", schema.Int(1, 255).In("packets"), 8, restart, general, "NTS-KE connections a client may make in a burst."),
		f("nts-server-name", schema.HostOrIP, nil, restart, general, "The NTP server NTS-KE tells clients to use, when it isn't this one."),
	},
	Status: []schema.StatusField{
		st("expanded-prefixes", schema.List(schema.InterfaceAddress, 4096), "What's allowed, as chronyd has it."),
		st("packets-received", anyStr, "NTP packets received from clients."),
		st("packets-dropped", anyStr, "NTP packets dropped by the rate limit."),
		st("client-log-dropped", anyStr, "Clients the rate limit stopped tracking."),
		st("nts-ke-dropped", anyStr, "NTS-KE connections dropped."),
		st("nts-connections", anyStr, "NTS-KE connections accepted."),
		st("nts-certificate-fingerprint", anyStr, "SHA-256 of the certificate NTS-KE serves, as written for chronyd."),
	},
	Validate: func(c *schema.RowCheck) {
		if c.Get("disabled").Bool() {
			return
		}
		if len(c.Get("allowed-zones").Items())+len(c.Get("allowed-networks").Items())+len(c.Get("allowed-prefixes").Items()) == 0 {
			c.Warn("W-NTP-8", "disabled", "nobody", "no zone, network or prefix is allowed, so nothing is served")
		}
		if !c.Get("local-clock").Bool() && (c.Get("local-orphan").Bool() || c.Get("local-distance").Str() != "1") {
			c.Warn("W-NTP-12", "local-orphan", "no-local-clock", "local-distance and local-orphan are for local-clock, which is off, so they do nothing")
		}
		if c.Get("local-clock").Bool() && c.Get("local-stratum").Int() < 5 {
			c.Warn("W-NTP-9", "local-stratum", "low", "a local clock below stratum 5 can win over real sources at its clients")
		}
		v4, v6 := 0, 0
		for _, a := range strs(c.Get("listen-address")) {
			if ad, err := netip.ParseAddr(a); err == nil && ad.Unmap().Is4() {
				v4++
			} else {
				v6++
			}
		}
		if v4 > 1 || v6 > 1 {
			c.Error("E-NTP-4", "listen-address", "one-per-family", "chrony binds one address of each family")
		}
		for _, z := range strs(c.Get("allowed-zones")) {
			name := z
			if r, ok := c.Config.Row("/firewall/zone", z); ok {
				name = r.Get("name").Str()
			}
			if !zoneAllows(c.Config, z, "ntp", "udp", 123) {
				c.Warn("W-NTP-7", "allowed-zones", "firewall", "zone "+name+" doesn't allow ntp to the box, so its clients can't reach the server")
			}
			if c.Get("nts-server").Bool() && !zoneAllows(c.Config, z, "", "tcp", int(c.Get("nts-port").Int())) {
				c.Warn("W-NTP-10", "nts-server", "firewall", "zone "+name+" doesn't allow TCP "+strconv.Itoa(int(c.Get("nts-port").Int()))+" to the box, so its clients can't reach NTS-KE")
			}
		}
		if c.Get("nts-server").Bool() {
			if ref := c.Get("nts-certificate").Str(); ref != "management" {
				r, ok := c.Config.Row(CertPath, ref)
				switch {
				case !ok:
				case r.Get("disabled").Bool():
					c.Error("E-NTP-5", "nts-certificate", "disabled", "certificate "+r.Get("name").Str()+" is disabled")
				case (r.Get("source").Str() == "imported" || r.Get("source").Str() == "csr") && r.Get("private-key").IsZero():
					c.Error("E-NTP-5", "nts-certificate", "no-key", "certificate "+r.Get("name").Str()+" has no private key, so NTS-KE can't serve it")
				}
			}
		}
	},
}

// ZonePrefixes are the prefixes of a zone's interfaces' addresses in the effective /ip/address: a
// pool's row counts once the pool has its piece and not before, as before it holds only a host part.
func ZonePrefixes(e *schema.Effective, zoneID string) []netip.Prefix {
	if e == nil || e.Config == nil {
		return nil
	}
	z, ok := e.Config.Row("/firewall/zone", zoneID)
	if !ok {
		return nil
	}
	var out []netip.Prefix
	for _, i := range strs(z.Get("interfaces")) {
		for _, p := range liveaddr.Prefixes(e, i) {
			p = p.Masked()
			if !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	return out
}

// zoneAllows is zoneAllowsMDNS for any service: the zone's pair to self accepts by default, or an
// accept rule from it or any to self covers the service with nothing narrowing it.
func zoneAllows(c *schema.Config, zone, service, proto string, port int) bool {
	return allowsToSelf(c, zone, service, proto, port)
}
