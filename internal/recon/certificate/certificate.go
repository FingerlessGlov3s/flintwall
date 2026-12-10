// Package certificate applies /system/certificate: the box-local CA (A-322), the management
// certificate it issues for the box's own names and addresses, certificates issued by it or
// self-signed, imported ones and requests, and ACME (A-312). What the core makes is kept in its own
// store and reaches the rest of the box through the dynamic layer, as a DHCP lease does: a row's
// certificate and private-key fields, with provenance dynamic:certificate. Private keys are in the
// secret store, under the master key, and the CA's and the ACME accounts' keys in a store of their
// own that nothing exports.
package certificate

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/certs"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/liveaddr"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/store"
)

// Secrets is the main secret store: leaf keys go in it, so the rest of the box resolves them as any
// secret field.
type Secrets interface {
	Put(plain []byte) (string, error)
	Get(ref string) ([]byte, error)
}

// Options say where things are.
type Options struct {
	// Dir holds the state and the store for the CA's and accounts' keys, on the state dataset.
	Dir     string
	Secrets Secrets
	// KeySource is the master key, for the CA's own store.
	KeySource store.KeySource
	Log       *slog.Logger
	Now       func() time.Time
	// HTTPPort is where http-01 is answered: 80, as RFC 8555 says. Unit tests use another.
	HTTPPort int
	// SystemBundle is the system's CA bundle, for an ACME directory with no trusted-certs.
	SystemBundle string
	// KernelPrefixes is an interface's addresses as the kernel has them now, with their prefix
	// lengths and without link-local or tentative ones. The management port's address lives in the
	// boot's own network file and not in the config (A-121), so a box with none in the config uses
	// these for the CA's readiness and the management certificate's names (A-1956). Nil means none.
	KernelPrefixes func(name string) []netip.Prefix
}

// Subsystem is the certificate store and the ACME client.
type Subsystem struct {
	o    Options
	keys *store.Secrets

	mu      sync.Mutex
	st      *state
	running *State // the running config's desired state, from the last Verify
	kick    chan string
	// challenges are those open now, for the challenge view and the firewall's implicit row.
	challenges map[string]challenge
	responder  *responder
	csrCache   map[string]string
	dnsStats   map[string]*dnsStat
	reconcile  func(cause string)
}

// New returns the subsystem, with its state read from disk.
func New(o Options) (*Subsystem, error) {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.HTTPPort == 0 {
		o.HTTPPort = 80
	}
	if o.SystemBundle == "" {
		o.SystemBundle = "/etc/ssl/certs/ca-certificates.crt"
	}
	if err := os.MkdirAll(o.Dir, 0o700); err != nil {
		return nil, err
	}
	keys, err := store.OpenSecrets(filepath.Join(o.Dir, "keys"), o.KeySource, o.Now)
	if err != nil {
		return nil, err
	}
	s := &Subsystem{o: o, keys: keys, kick: make(chan string, 1), challenges: map[string]challenge{}, csrCache: map[string]string{},
		dnsStats: map[string]*dnsStat{}}
	s.responder = &responder{port: o.HTTPPort, tokens: map[string]string{}}
	if s.st, err = s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

// issued is a certificate the core made or received, kept by row id, or "management".
type issued struct {
	Spec    string    `json:"spec"`
	Chain   string    `json:"chain"`
	KeyRef  string    `json:"key-ref"`
	Issued  time.Time `json:"issued"`
	Because string    `json:"because"`
	// CA is the fingerprint of the box CA that signed a local-ca certificate.
	CA        string    `json:"ca,omitempty"`
	RenewAt   time.Time `json:"renew-at"`
	RenewFrom string    `json:"renew-from"`
	Uncovered []string  `json:"uncovered,omitempty"`
	// ACME's.
	OrderURL   string            `json:"order-url,omitempty"`
	CertURL    string            `json:"cert-url,omitempty"`
	Challenges map[string]string `json:"challenges,omitempty"`
	ARIStart   time.Time         `json:"ari-start,omitzero"`
	ARIEnd     time.Time         `json:"ari-end,omitzero"`
	ARIExplain string            `json:"ari-explain,omitempty"`
	ARINext    time.Time         `json:"ari-next,omitzero"`
	Revoked    string            `json:"revoked,omitempty"`
}

// run is an ACME certificate's ordering state.
type run struct {
	Spec        string    `json:"spec"`
	Status      string    `json:"status"`
	Queued      bool      `json:"queued"`
	Because     string    `json:"because"`
	LastAttempt time.Time `json:"last-attempt,omitzero"`
	LastResult  string    `json:"last-result,omitempty"`
	LastError   string    `json:"last-error,omitempty"`
	RetryAfter  time.Time `json:"retry-after,omitzero"`
	Failures    int       `json:"failures"`
}

// account is an ACME account as the CA has it.
type account struct {
	Directory   string    `json:"directory"`
	URL         string    `json:"url,omitempty"`
	KeyRef      string    `json:"key-ref"`
	KeyAlg      string    `json:"key-alg"`
	Contact     []string  `json:"contact,omitempty"`
	Registered  time.Time `json:"registered,omitzero"`
	LastError   string    `json:"last-error,omitempty"`
	Terms       string    `json:"terms,omitempty"`
	Website     string    `json:"website,omitempty"`
	Profiles    []string  `json:"profiles,omitempty"`
	ARI         bool      `json:"ari"`
	EABRequired bool      `json:"eab-required"`
	Deactivated bool      `json:"deactivated"`
	// NextKeyRef is a new key stored and named here before the CA is asked to take it, so a stop or a failed
	// save between the two leaves the box holding both keys, and the next request finds out which one the CA
	// has. KeyRef stays the old key until then.
	NextKeyRef string `json:"next-key-ref,omitempty"`
	NextKeyAlg string `json:"next-key-alg,omitempty"`
}

type caState struct {
	Chain   string    `json:"chain"`
	KeyRef  string    `json:"key-ref"`
	Spec    string    `json:"spec"`
	Created time.Time `json:"created"`
}

type state struct {
	CA       *caState            `json:"ca,omitempty"`
	Certs    map[string]*issued  `json:"certs"`
	Runs     map[string]*run     `json:"runs"`
	Accounts map[string]*account `json:"accounts"`
	// Imported are the certificate and key references last checked for imported and csr rows.
	Imported map[string]string `json:"imported"`
}

func (s *Subsystem) statePath() string { return filepath.Join(s.o.Dir, "state.json") }

func (s *Subsystem) load() (*state, error) {
	st := &state{}
	data, err := os.ReadFile(s.statePath())
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if err == nil {
		if err := json.Unmarshal(data, st); err != nil {
			return nil, fmt.Errorf("certificate state: %w", err)
		}
	}
	if st.Certs == nil {
		st.Certs = map[string]*issued{}
	}
	if st.Runs == nil {
		st.Runs = map[string]*run{}
	}
	if st.Accounts == nil {
		st.Accounts = map[string]*account{}
	}
	if st.Imported == nil {
		st.Imported = map[string]string{}
	}
	return st, nil
}

// save writes the state; the caller holds mu.
func (s *Subsystem) save() error {
	data, err := json.MarshalIndent(s.st, "", "\t")
	if err != nil {
		return err
	}
	return store.WriteAtomic(s.statePath(), data, 0o600)
}

// update changes the state under the lock and saves it.
func (s *Subsystem) update(f func(st *state)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f(s.st)
	return s.save()
}

// Name implements recon.Subsystem.
func (s *Subsystem) Name() string { return "certificate" }

// DependsOn implements recon.Subsystem.
func (s *Subsystem) DependsOn() []string { return nil }

// leaf is a certificate the core makes itself.
type leaf struct {
	ID, Name, Source string
	Spec             string
	Req              certs.LeafRequest
	Key              certs.KeySpec
	RenewBefore      time.Duration
	Management       bool
}

// acmeSpec is what an ACME certificate is ordered with. Its references are resolved by the worker.
type acmeSpec struct {
	ID, Name      string
	Spec          string
	Names         []string
	Key           certs.KeySpec
	Account       acctSpec
	Challenge     string
	Zones         []string
	DNS           *dnsSpec
	Profile       string
	Preferred     string
	ReuseKey      bool
	ARI           bool
	RenewBefore   time.Duration
	ExpiryWarning []time.Duration
}

type acctSpec struct {
	ID, Name, Directory, KeyAlg, EABKeyID, EABKeyRef string
	Contact                                          []string
	Trusted                                          []string // PEM
	Terms                                            bool
}

type dnsSpec struct {
	ID, Name, Zone, KeyName, Algorithm, SecretRef, Transport string
	Server                                                   netip.AddrPort
	TTL                                                      int
	CheckVisible                                             bool
	Delay                                                    time.Duration
}

// caWant is the CA the settings describe.
type caWant struct {
	Spec        string
	CommonName  string
	Key         certs.KeySpec
	Lifetime    time.Duration
	Constrained bool
	// Ready says the CA can be made: the box has a management address its constraints can name,
	// or a local-ca row needs it. Made on an empty box, it would permit no address of the box's.
	Ready       bool
	Constraints certs.Constraints
	// FromKernel says the management addresses are the kernel's, as the config has none (A-1956);
	// KernelIfaces are the interfaces they were read from and Kernel what was read, for the worker to
	// notice a change.
	FromKernel   bool
	KernelIfaces []string
	Kernel       []netip.Prefix
}

// State is what the subsystem wants or finds.
type State struct {
	CA        caWant
	HaveCA    bool   // actual: a CA is in the store
	CASpec    string // actual: the spec it was made with
	Leaves    map[string]leaf
	ACME      map[string]acmeSpec
	Imported  map[string]string // row id -> certificate and key reference, to check at commit
	ImportKey map[string][2]string
	// Expiry is each row's warning thresholds, for the alarms.
	Expiry map[string][]time.Duration
	Names  map[string]string
	// Accounts and DNS are the account and update rows, by id.
	Accounts map[string]acctSpec
	DNS      map[string]dnsSpec
}

func hashOf(parts ...any) string {
	h := sha256.New()
	for _, p := range parts {
		fmt.Fprintf(h, "%v\x00", p)
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

func strs(v schema.Value) []string {
	var out []string
	for _, it := range v.Items() {
		out = append(out, it.Str())
	}
	return out
}

func durations(v schema.Value) []time.Duration {
	var out []time.Duration
	for _, s := range strs(v) {
		if d, err := schema.ParseDuration(s); err == nil {
			out = append(out, d)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] > out[j] })
	return out
}

func renewBefore(v schema.Value) time.Duration {
	if v.IsWord("auto") || v.IsZero() {
		return 0
	}
	d, _ := schema.ParseDuration(v.Str())
	return d
}

// privateBlocks are the ranges a box's own private address permits the whole of, so renumbering
// within one keeps the box CA's constraints: RFC 1918, shared address space and ULAs.
var privateBlocks = []netip.Prefix{
	netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, 0, 0}), 8),
	netip.PrefixFrom(netip.AddrFrom4([4]byte{172, 16, 0, 0}), 12),
	netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 168, 0, 0}), 16),
	netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64, 0, 0}), 10),
	netip.MustParsePrefix("fc00::/7"),
}

// LocalSuffixes are the DNS suffixes the box CA permits beside the box's own name: the special-use
// home.arpa (RFC 8375), internal, which ICANN keeps for private use, local for mDNS, and lan.
var LocalSuffixes = []string{"home.arpa", "internal", "local", "lan"}

// mgmtIfaces are the interfaces of the zones naming any management service.
func mgmtIfaces(e *schema.Effective) []string {
	ifaces := map[string]bool{}
	for _, z := range e.Rows("/firewall/zone") {
		if z.Get("disabled").Bool() || len(fwschema.ZoneManagement(z)) == 0 {
			continue
		}
		for _, i := range strs(z.Get("interfaces")) {
			ifaces[i] = true
		}
	}
	out := make([]string, 0, len(ifaces))
	for i := range ifaces {
		out = append(out, i)
	}
	sort.Strings(out)
	return out
}

// cleanPrefixes sorts and de-duplicates addresses, leaving out link-local ones: they name nothing a
// certificate can be checked against.
func cleanPrefixes(in []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range in {
		if p.IsValid() && !p.Addr().IsLinkLocalUnicast() {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int { return strings.Compare(a.String(), b.String()) })
	return slices.Compact(out)
}

// configMgmtAddresses are the box's addresses on interfaces in zones naming any management service,
// from the config's /ip/address rows.
func configMgmtAddresses(e *schema.Effective) []netip.Prefix {
	ifaces := map[string]bool{}
	for _, i := range mgmtIfaces(e) {
		ifaces[i] = true
	}
	var out []netip.Prefix
	// A pool's row counts once it has its piece: before that it is only a host part.
	for i := range ifaces {
		out = append(out, liveaddr.Prefixes(e, i)...)
	}
	return cleanPrefixes(out)
}

// kernelMgmtAddresses are the addresses the kernel has on the given interfaces.
func kernelMgmtAddresses(look func(string) []netip.Prefix, ifaces []string) []netip.Prefix {
	if look == nil {
		return nil
	}
	var out []netip.Prefix
	for _, i := range ifaces {
		out = append(out, look(i)...)
	}
	return cleanPrefixes(out)
}

// mgmtAddresses are the box's management addresses: those in the config, and with none there, those
// the kernel has on the management zones' interfaces, as the first management port's address is the
// boot's and not the config's (A-1956). Which it was is the second result. A link-local address is
// never used, so a port with only link-local IPv6 and no IPv4 has none.
func mgmtAddresses(e *schema.Effective, look func(string) []netip.Prefix) (addrs []netip.Prefix, fromKernel bool) {
	if a := configMgmtAddresses(e); len(a) > 0 {
		return a, false
	}
	return kernelMgmtAddresses(look, mgmtIfaces(e)), true
}

// boxConstraints are the box's own names and the blocks its management addresses are in.
func boxConstraints(e *schema.Effective, addrs []netip.Prefix, extra []string) certs.Constraints {
	var c certs.Constraints
	host := ""
	if r := e.Rows("/system/identity"); len(r) > 0 {
		host = strings.ToLower(r[0].Get("name").Str())
	}
	if host != "" {
		c.DNS = append(c.DNS, host)
	}
	c.DNS = append(c.DNS, LocalSuffixes...)
	for _, p := range addrs {
		block := p.Masked()
		for _, b := range privateBlocks {
			if b.Contains(p.Addr()) {
				block = b
			}
		}
		c.Prefixes = append(c.Prefixes, block)
	}
	for _, x := range extra {
		if p, err := netip.ParsePrefix(x); err == nil {
			c.Prefixes = append(c.Prefixes, p.Masked())
		} else {
			c.DNS = append(c.DNS, x)
		}
	}
	slices.Sort(c.DNS)
	c.DNS = slices.Compact(c.DNS)
	slices.SortFunc(c.Prefixes, func(a, b netip.Prefix) int { return strings.Compare(a.String(), b.String()) })
	c.Prefixes = slices.Compact(c.Prefixes)
	return c
}

// MgmtNames are the management certificate's names, from the config, and with no management address
// in the config, from look: an interface's addresses in the kernel (nil for none).
func MgmtNames(e *schema.Effective, look func(string) []netip.Prefix) []string {
	addrs, _ := mgmtAddresses(e, look)
	return mgmtNames(e, addrs)
}

func mgmtNames(e *schema.Effective, addrs []netip.Prefix) []string {
	m := e.Rows(system.MgmtCertPath)[0]
	var names []string
	if m.Get("include-host-name").Bool() {
		if r := e.Rows("/system/identity"); len(r) > 0 {
			names = append(names, strings.ToLower(r[0].Get("name").Str()))
		}
	}
	names = append(names, strs(m.Get("extra-names"))...)
	if m.Get("include-addresses").Bool() {
		for _, p := range addrs {
			names = append(names, p.Addr().String())
		}
	}
	var out []string
	for _, n := range names {
		if n != "" && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

func subjectOf(r schema.EffRow, names []string) certs.Subject {
	cn := r.Get("common-name").Str()
	if cn == "" && len(names) > 0 {
		cn = names[0]
	}
	return certs.Subject{CommonName: cn, Organization: r.Get("organization").Str(), Unit: r.Get("unit").Str(),
		Locality: r.Get("locality").Str(), State: r.Get("state").Str(), Country: r.Get("country").Str()}
}

// Desired implements recon.Subsystem. It keeps and acts on nothing unless e.Running: the time a renewal
// falls due is Actual's to see.
func (s *Subsystem) Desired(e *schema.Effective) (recon.State, error) {
	st := State{Leaves: map[string]leaf{}, ACME: map[string]acmeSpec{}, Imported: map[string]string{}, ImportKey: map[string][2]string{},
		Expiry: map[string][]time.Duration{}, Names: map[string]string{}, Accounts: map[string]acctSpec{}, DNS: map[string]dnsSpec{}}
	// The web service's redirect on the responder's port answers challenges itself (A-1534). Only the
	// config that runs says so: a dry run that turns the redirect on must not close the responder's
	// listener under an order in flight (A-4006).
	if p := fwschema.WebRedirectPort(e.Config); e.Running {
		s.responder.setExternal(p != 0 && p == s.responder.port)
	}
	ca := e.Rows(system.CAPath)[0]
	addrs, fromKernel := mgmtAddresses(e, s.o.KernelPrefixes)
	st.CA = caWant{CommonName: ca.Get("common-name").Str(), Key: certs.KeySpec{Type: ca.Get("key-type").Str(), Size: ca.Get("key-size").Str()},
		Lifetime: time.Duration(ca.Get("days-valid").Int()) * 24 * time.Hour, Constrained: ca.Get("name-constraints").Bool(),
		Constraints: boxConstraints(e, addrs, strs(ca.Get("permitted-names")))}
	if fromKernel {
		st.CA.FromKernel, st.CA.KernelIfaces, st.CA.Kernel = true, mgmtIfaces(e), addrs
	}
	st.CA.Ready = len(addrs) > 0 || slices.ContainsFunc(e.Rows(system.CertPath), func(r schema.EffRow) bool {
		return r.Get("source").Str() == "local-ca" && !r.Get("disabled").Bool()
	})
	// The spec is the settings, not the constraints the box's addresses give: those are fixed when
	// the CA is made, and an address change makes a new leaf, not a new CA.
	st.CA.Spec = hashOf(st.CA.CommonName, st.CA.Key.String(), st.CA.Lifetime, st.CA.Constrained, strs(ca.Get("permitted-names")))

	m := e.Rows(system.MgmtCertPath)[0]
	names := mgmtNames(e, addrs)
	mk := certs.KeySpec{Type: m.Get("key-type").Str(), Size: m.Get("key-size").Str()}
	life := time.Duration(m.Get("days-valid").Int()) * 24 * time.Hour
	cn := "flintwall"
	if len(names) > 0 {
		cn = names[0]
	}
	st.Leaves[system.Management] = leaf{ID: system.Management, Name: system.Management, Source: "local-ca", Management: true,
		Spec: hashOf(names, mk.String(), life), Key: mk, RenewBefore: renewBefore(m.Get("renew-before")),
		Req: certs.LeafRequest{Subject: certs.Subject{CommonName: cn}, Names: certs.SplitNames(names), Usage: certs.Usage{"digital-signature", "key-encipherment", "tls-server"}, Lifetime: life}}
	st.Expiry[system.Management] = []time.Duration{30 * 24 * time.Hour, 7 * 24 * time.Hour, 24 * time.Hour}
	st.Names[system.Management] = system.Management

	for _, r := range e.Rows(system.ACMEAccountPath) {
		if r.Get("disabled").Bool() {
			continue
		}
		a := acctSpec{ID: r.ID, Name: r.Get("name").Str(), Directory: r.Get("directory-url").Str(), KeyAlg: r.Get("key-algorithm").Str(),
			EABKeyID: r.Get("eab-key-id").Str(), EABKeyRef: r.Get("eab-hmac-key").Str(), Contact: strs(r.Get("contact")), Terms: r.Get("terms-agreed").Bool()}
		for _, id := range strs(r.Get("trusted-certs")) {
			if t, ok := e.Row(system.CertPath, id); ok {
				// A disabled row, or one not trusted, gives "", which the client refuses: the account's
				// directory is then not reached on the strength of a CA that was switched off.
				a.Trusted = append(a.Trusted, system.TrustedPEM(t))
			}
		}
		st.Accounts[r.ID] = a
	}
	for _, r := range e.Rows(system.DNSUpdatePath) {
		if r.Get("disabled").Bool() {
			continue
		}
		addr, _ := netip.ParseAddr(r.Get("server").Str())
		delay, _ := schema.ParseDuration(r.Get("propagation-delay").Str())
		st.DNS[r.ID] = dnsSpec{ID: r.ID, Name: r.Get("name").Str(), Zone: r.Get("zone").Str(), KeyName: r.Get("tsig-key-name").Str(),
			Algorithm: r.Get("tsig-algorithm").Str(), SecretRef: r.Get("tsig-secret").Str(), Transport: r.Get("transport").Str(),
			Server: netip.AddrPortFrom(addr, uint16(r.Get("port").Int())), TTL: int(r.Get("ttl").Int()), CheckVisible: r.Get("check-visible").Bool(), Delay: delay}
	}

	for _, r := range e.Rows(system.CertPath) {
		if r.Get("disabled").Bool() {
			continue
		}
		st.Expiry[r.ID] = durations(r.Get("expiry-warning"))
		st.Names[r.ID] = r.Get("name").Str()
		sans := strs(r.Get("subject-alt-name"))
		key := certs.KeySpec{Type: r.Get("key-type").Str(), Size: r.Get("key-size").Str()}
		usage := certs.Usage(strs(r.Get("key-usage")))
		switch src := r.Get("source").Str(); src {
		case "local-ca", "self-signed":
			life := time.Duration(r.Get("days-valid").Int()) * 24 * time.Hour
			subj := subjectOf(r, sans)
			st.Leaves[r.ID] = leaf{ID: r.ID, Name: r.Get("name").Str(), Source: src, Key: key, RenewBefore: renewBefore(r.Get("renew-before")),
				Spec: hashOf(src, subj, sans, key.String(), life, usage),
				Req:  certs.LeafRequest{Subject: subj, Names: certs.SplitNames(sans), Usage: usage, Lifetime: life}}
		case "acme":
			a := acmeSpec{ID: r.ID, Name: r.Get("name").Str(), Names: sans, Key: key, Account: st.Accounts[r.Get("acme-account").Str()],
				Challenge: r.Get("acme-challenge").Str(), Profile: r.Get("acme-profile").Str(), Preferred: r.Get("acme-preferred-chain").Str(),
				ReuseKey: r.Get("acme-reuse-key").Bool(), ARI: r.Get("acme-renewal-info").Bool(), RenewBefore: renewBefore(r.Get("renew-before"))}
			for _, z := range strs(r.Get("acme-http-zones")) {
				if zr, ok := e.Row("/firewall/zone", z); ok {
					a.Zones = append(a.Zones, zr.Get("name").Str())
				}
			}
			if d, ok := st.DNS[r.Get("acme-dns-update").Str()]; ok && a.Challenge == "dns-01" {
				a.DNS = &d
			}
			// What a new order is needed for: the names, key, account and profile. How a name is
			// proved can change without one.
			a.Spec = hashOf(sans, key.String(), a.Account.ID, a.Account.Directory, a.Profile)
			st.ACME[r.ID] = a
		case "imported", "csr":
			if c := r.Get("certificate").Str(); c != "" {
				k := r.Get("private-key").Str()
				st.Imported[r.ID] = hashOf(c, k)
				st.ImportKey[r.ID] = [2]string{c, k}
			}
		}
	}
	return st, nil
}

// Actual implements recon.Subsystem: what's in the store, with anything whose renewal is due, or
// whose CA has changed, shown as stale, so Plan makes it again.
func (s *Subsystem) Actual(context.Context) (recon.State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := State{Leaves: map[string]leaf{}, ACME: map[string]acmeSpec{}, Imported: map[string]string{}}
	caFP := ""
	if s.st.CA != nil {
		st.HaveCA, st.CASpec = true, s.st.CA.Spec
		if c, err := certs.ParseCerts([]byte(s.st.CA.Chain)); err == nil {
			caFP = certs.Fingerprint(c[0])
		}
	}
	now := s.o.Now()
	for id, is := range s.st.Certs {
		spec := is.Spec
		if is.CA != "" && is.CA != caFP {
			spec = "stale: the box CA changed"
		}
		if !is.RenewAt.IsZero() && !now.Before(is.RenewAt) {
			spec = "stale: renewal due"
		}
		if r, ok := s.st.Runs[id]; ok {
			st.ACME[id] = acmeSpec{ID: id, Spec: r.Spec}
			continue
		}
		st.Leaves[id] = leaf{ID: id, Spec: spec}
	}
	for id, r := range s.st.Runs {
		if _, ok := st.ACME[id]; !ok {
			st.ACME[id] = acmeSpec{ID: id, Spec: r.Spec}
		}
	}
	for id, h := range s.st.Imported {
		st.Imported[id] = h
	}
	return st, nil
}

type op struct {
	Leaf   leaf
	ACME   acmeSpec
	CA     caWant
	Import [2]string
	Name   string
}

// Plan implements recon.Subsystem.
func (s *Subsystem) Plan(desired, actual recon.State) []recon.Op {
	d := desired.(State)
	var a State
	if actual != nil {
		a = actual.(State)
	}
	var ops []recon.Op
	haveCA := a.HaveCA
	if !a.HaveCA && d.CA.Ready {
		ops = append(ops, recon.Op{Kind: "create", Object: "box CA", Detail: "first start: the CA that issues the management certificate", Impact: schema.Live, Data: op{CA: d.CA}})
		haveCA = true
	}
	ids := make([]string, 0, len(d.Leaves))
	for id := range d.Leaves {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		l := d.Leaves[id]
		if l.Source == "local-ca" && !haveCA {
			continue // it waits for the CA, which waits for the box to have a management address
		}
		got, ok := a.Leaves[id]
		if ok && got.Spec == l.Spec {
			continue
		}
		why := "new"
		switch {
		case ok && strings.HasPrefix(got.Spec, "stale: "):
			why = strings.TrimPrefix(got.Spec, "stale: ")
		case ok:
			why = "what it's for changed"
		}
		ops = append(ops, recon.Op{Kind: "issue", Object: "certificate " + l.Name, Detail: l.Source + ": " + why, Impact: schema.Live, Data: op{Leaf: l, Name: why}})
	}
	ids = ids[:0]
	for id := range d.ACME {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		q := d.ACME[id]
		if got, ok := a.ACME[id]; ok && got.Spec == q.Spec {
			continue
		}
		ops = append(ops, recon.Op{Kind: "order", Object: "certificate " + q.Name, Detail: "acme: ordered in the background, and status says how it goes", Impact: schema.Live, Data: op{ACME: q}})
	}
	ids = ids[:0]
	for id := range d.Imported {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if a.Imported[id] == d.Imported[id] {
			continue
		}
		ops = append(ops, recon.Op{Kind: "check", Object: "certificate " + d.Names[id], Detail: "the key against the certificate", Impact: schema.Live, Data: op{Import: d.ImportKey[id], Name: id}})
	}
	var gone []string
	for id := range a.Leaves {
		if _, ok := d.Leaves[id]; !ok {
			if _, acme := d.ACME[id]; !acme {
				gone = append(gone, id)
			}
		}
	}
	for id := range a.ACME {
		if _, ok := d.ACME[id]; !ok {
			gone = append(gone, id)
		}
	}
	for id := range a.Imported {
		if _, ok := d.Imported[id]; !ok {
			gone = append(gone, id)
		}
	}
	sort.Strings(gone)
	gone = slices.Compact(gone)
	for _, id := range gone {
		ops = append(ops, recon.Op{Kind: "remove", Object: "certificate " + id, Detail: "its row is gone or disabled", Impact: schema.Live, Remove: true, Data: op{Name: id}})
	}
	return ops
}

// Check implements recon.Subsystem: an imported key has to be its certificate's (E-CERT-5).
func (s *Subsystem) Check(_ context.Context, ops []recon.Op) error {
	for _, o := range ops {
		if o.Kind != "check" {
			continue
		}
		d := o.Data.(op)
		if d.Import[1] == "" {
			continue
		}
		chain, err := certs.ParseCerts([]byte(d.Import[0]))
		if err != nil {
			return fmt.Errorf("E-CERT-6: %s: %v", o.Object, err)
		}
		plain, err := s.o.Secrets.Get(d.Import[1])
		if err != nil {
			return fmt.Errorf("%s: its key can't be read from the secret store", o.Object)
		}
		key, err := certs.ParseKey(plain, "")
		if err != nil || !certs.KeyMatches(chain[0], key) {
			return fmt.Errorf("E-CERT-5: %s: the private key isn't the certificate's", o.Object)
		}
	}
	return nil
}

// Apply implements recon.Subsystem.
func (s *Subsystem) Apply(_ context.Context, ops []recon.Op) error {
	for _, o := range ops {
		d := o.Data.(op)
		switch o.Kind {
		case "create":
			if err := s.makeCA(d.CA); err != nil {
				return err
			}
		case "issue":
			if err := s.issue(d.Leaf, d.Name); err != nil {
				return fmt.Errorf("%s: %w", o.Object, err)
			}
		case "order":
			q := d.ACME
			if err := s.update(func(st *state) {
				r := st.Runs[q.ID]
				if r == nil {
					r = &run{Status: "idle"}
					st.Runs[q.ID] = r
				}
				because := "new"
				if r.Spec != "" {
					because = "the names, key, account or profile changed"
				}
				r.Spec, r.Queued, r.Because, r.Failures, r.RetryAfter = q.Spec, true, because, 0, time.Time{}
			}); err != nil {
				return err
			}
			s.poke("order " + q.Name)
		case "check":
			if err := s.update(func(st *state) { st.Imported[d.Name] = hashOf(d.Import[0], d.Import[1]) }); err != nil {
				return err
			}
		case "remove":
			if err := s.update(func(st *state) {
				delete(st.Certs, d.Name)
				delete(st.Runs, d.Name)
				delete(st.Imported, d.Name)
			}); err != nil {
				return err
			}
		}
	}
	return nil
}

// poke wakes the worker.
func (s *Subsystem) poke(cause string) {
	select {
	case s.kick <- cause:
	default:
	}
}

// caKey reads the CA's certificate and key.
func (s *Subsystem) caKey() (*x509.Certificate, crypto.Signer, error) {
	s.mu.Lock()
	ca := s.st.CA
	s.mu.Unlock()
	if ca == nil {
		return nil, nil, errors.New("there's no box CA yet")
	}
	chain, err := certs.ParseCerts([]byte(ca.Chain))
	if err != nil {
		return nil, nil, err
	}
	plain, err := s.keys.Get(ca.KeyRef)
	if err != nil {
		return nil, nil, errors.New("the box CA's key can't be read: " + err.Error())
	}
	key, err := certs.ParseKey(plain, "")
	if err != nil {
		return nil, nil, err
	}
	return chain[0], key, nil
}

// makeCA makes the box CA, and with one already there, replaces it: everything it signed is then
// stale, and is issued again by the next pass.
func (s *Subsystem) makeCA(w caWant) error {
	key, err := certs.GenerateKey(w.Key)
	if err != nil {
		return err
	}
	now := s.o.Now()
	cn := w.CommonName
	if cn == "" {
		host := "box"
		if len(w.Constraints.DNS) > 0 && !slices.Contains(LocalSuffixes, w.Constraints.DNS[0]) {
			host = w.Constraints.DNS[0]
		}
		cn = "Flintwall CA " + host + " " + now.UTC().Format("2006-01-02")
	}
	ca, err := certs.NewCA(certs.CARequest{CommonName: cn, Lifetime: w.Lifetime, Constrained: w.Constrained, Constraints: w.Constraints, Now: now}, key)
	if err != nil {
		return err
	}
	pemKey, err := certs.MarshalKey(key)
	if err != nil {
		return err
	}
	ref, err := s.keys.Put(pemKey)
	if err != nil {
		return err
	}
	var old string
	err = s.update(func(st *state) {
		if st.CA != nil {
			old = st.CA.KeyRef
		}
		st.CA = &caState{Chain: certs.EncodeCerts([]*x509.Certificate{ca}), KeyRef: ref, Spec: w.Spec, Created: now.UTC()}
	})
	if err != nil {
		return err
	}
	s.o.Log.Info("the box CA was made", "fingerprint", certs.Fingerprint(ca), "subject", ca.Subject.String())
	if old != "" {
		// gcKeys keeps the new CA's key and every ACME account's; collecting with the CA's alone
		// removed the accounts' keys.
		s.gcKeys()
	}
	s.poke("box CA made")
	return nil
}

// issue makes a local-ca or self-signed certificate, with a new key.
func (s *Subsystem) issue(l leaf, because string) error {
	key, err := certs.GenerateKey(l.Key)
	if err != nil {
		return err
	}
	now := s.o.Now()
	req := l.Req
	req.Now = now
	is := &issued{Spec: l.Spec, Issued: now.UTC(), Because: because}
	var c *x509.Certificate
	var chain []*x509.Certificate
	if l.Source == "self-signed" {
		if c, err = certs.SelfSigned(req, key); err != nil {
			return err
		}
		chain = []*x509.Certificate{c}
	} else {
		ca, caKey, err := s.caKey()
		if err != nil {
			return err
		}
		// Names the CA's constraints don't permit are left out, and said so, rather than issuing a
		// certificate a browser will refuse.
		if cons, ok := certs.ConstraintsOf(ca); ok {
			var keep certs.Names
			for _, n := range req.Names.DNS {
				if cons.Permits(certs.Names{DNS: []string{n}}) == nil {
					keep.DNS = append(keep.DNS, n)
				} else {
					is.Uncovered = append(is.Uncovered, n)
				}
			}
			for _, a := range req.Names.IPs {
				if cons.Permits(certs.Names{IPs: []netip.Addr{a}}) == nil {
					keep.IPs = append(keep.IPs, a)
				} else {
					is.Uncovered = append(is.Uncovered, a.String())
				}
			}
			is.Uncovered = append(is.Uncovered, req.Names.Emails...)
			req.Names = keep
			if cons.Permits(certs.Names{DNS: []string{req.Subject.CommonName}}) != nil && len(keep.DNS) > 0 {
				req.Subject.CommonName = keep.DNS[0]
			}
		}
		if c, err = certs.Issue(req, key.Public(), ca, caKey); err != nil {
			return err
		}
		chain = []*x509.Certificate{c, ca}
		is.CA = certs.Fingerprint(ca)
	}
	pemKey, err := certs.MarshalKey(key)
	if err != nil {
		return err
	}
	ref, err := s.o.Secrets.Put(pemKey)
	if err != nil {
		return err
	}
	is.Chain, is.KeyRef = certs.EncodeCerts(chain), ref
	is.RenewAt = certs.FallbackRenewal(c.NotBefore, c.NotAfter, l.RenewBefore)
	is.RenewFrom = "renew-before"
	if err := s.update(func(st *state) { st.Certs[l.ID] = is }); err != nil {
		return err
	}
	s.o.Log.Info("certificate issued", "certificate", l.Name, "because", because, "fingerprint", certs.Fingerprint(c), "names", strings.Join(certs.Describe(chain, nil).Names, ","))
	// What uses it reads it from the dynamic layer, which this pass built before it was made.
	s.poke("certificate " + l.Name + " issued")
	return nil
}

// Verify implements recon.Subsystem. It keeps the running desired state for the worker and the
// actions, and reports a local certificate that isn't what's wanted, which the next pass makes.
func (s *Subsystem) Verify(_ context.Context, desired recon.State) []recon.Drift {
	d := desired.(State)
	s.mu.Lock()
	s.running = &d
	defer s.mu.Unlock()
	var out []recon.Drift
	if s.st.CA == nil && d.CA.Ready {
		out = append(out, recon.Drift{Object: "box CA", Field: "certificate", Want: "made", Got: "none"})
	}
	for id, l := range d.Leaves {
		if l.Source == "local-ca" && s.st.CA == nil {
			continue // waiting for the CA, which status says
		}
		if is, ok := s.st.Certs[id]; !ok || is.Spec != l.Spec {
			got := "none"
			if ok {
				got = "issued for other settings"
			}
			out = append(out, recon.Drift{Object: "certificate " + l.Name, Field: "certificate", Want: "issued", Got: got})
		}
	}
	return out
}

// Layer is the dynamic layer: what the core made, on the rows it's for, and the challenges open now.
func (s *Subsystem) Layer(c *schema.Config) schema.Layer {
	l := schema.Layer{Fields: map[schema.RowKey]map[string]schema.LayerValue{}, Rows: map[schema.RowKey]schema.Row{}, RowOwners: map[schema.RowKey]string{}}
	s.mu.Lock()
	defer s.mu.Unlock()
	set := func(key schema.RowKey, is *issued) {
		l.Fields[key] = map[string]schema.LayerValue{
			"certificate": {Value: val(schema.Text(1<<17), is.Chain), Owner: "certificate"},
			"private-key": {Value: val(schema.Secret, is.KeyRef), Owner: "certificate"},
		}
	}
	if is, ok := s.st.Certs[system.Management]; ok && is.Chain != "" {
		set(schema.RowKey{Path: system.MgmtCertPath, ID: schema.SingletonID}, is)
	}
	for _, r := range c.Rows(system.CertPath) {
		switch r.Get("source").Str() {
		case "imported", "csr":
			continue
		}
		if is, ok := s.st.Certs[r.ID]; ok && is.Chain != "" && is.Revoked == "" {
			set(schema.RowKey{Path: system.CertPath, ID: r.ID}, is)
		}
	}
	for id, ch := range s.challenges {
		row := schema.NewRow(id, "")
		for k, v := range ch.fields() {
			row = row.With(k, v)
		}
		key := schema.RowKey{Path: system.ChallengePath, ID: id}
		l.Rows[key] = row
		l.RowOwners[key] = "certificate"
	}
	return l
}

// expirySeverity is the severity at the i'th of n expiry-warning thresholds, largest first: warning at
// the first, critical at the last, error between. One threshold is a warning, as it always was.
func expirySeverity(i, n int) string {
	if n < 2 {
		return "warning"
	}
	return []string{"warning", "error", "critical"}[(2*i+(n-1)/2)/(n-1)]
}

// Alerts implements recon.Alerter: expiry, a CA whose settings wait for rotate, names the CA can't
// cover, and ACME failures.
func (s *Subsystem) Alerts(_ context.Context, desired recon.State) []recon.Alert {
	d, ok := desired.(State)
	if !ok {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.o.Now()
	var out []recon.Alert
	if s.st.CA != nil {
		if s.st.CA.Spec != d.CA.Spec {
			out = append(out, recon.Alert{Kind: "certificate-ca-pending", Detail: "the box CA's settings differ from the CA in use, until rotate"})
		}
		if c, err := certs.ParseCerts([]byte(s.st.CA.Chain)); err == nil && c[0].NotAfter.Sub(now) < 90*24*time.Hour {
			out = append(out, recon.Alert{Kind: "certificate-expiring:box-ca", Detail: "the box CA ends at " + c[0].NotAfter.UTC().Format(time.RFC3339) + ": rotate it, and give browsers the new one"})
		}
	}
	check := func(id, name, chainPEM string) {
		chain, err := certs.ParseCerts([]byte(chainPEM))
		if err != nil {
			return
		}
		in := certs.Describe(chain, nil)
		left := in.ChainNotAfter.Sub(now)
		switch {
		case left <= 0:
			out = append(out, recon.Alert{Kind: "certificate-expired:" + name, Detail: "certificate " + name + " ended at " + in.ChainNotAfter.Format(time.RFC3339)})
		default:
			// Every threshold counts: the smallest one reached names the alarm, and each later
			// threshold raises its severity, which is an event and ends an acknowledgement of the earlier.
			ws := d.Expiry[id]
			reached := -1
			for i, w := range ws {
				if left < w {
					reached = i
				}
			}
			if reached >= 0 {
				out = append(out, recon.Alert{Kind: "certificate-expiring:" + name, Severity: expirySeverity(reached, len(ws)),
					Detail: fmt.Sprintf("certificate %s ends at %s, within %s", name, in.ChainNotAfter.Format(time.RFC3339), schema.FormatDuration(ws[reached]))})
			}
		}
	}
	for id, name := range d.Names {
		if is, ok := s.st.Certs[id]; ok && is.Chain != "" {
			check(id, name, is.Chain)
			if len(is.Uncovered) > 0 {
				out = append(out, recon.Alert{Kind: "certificate-uncovered:" + name, Detail: "the box CA's name constraints don't permit " + strings.Join(is.Uncovered, ", ") + ": add them to permitted-names and rotate, or use another certificate"})
			}
		} else if kp, ok := d.ImportKey[id]; ok {
			check(id, name, kp[0])
		}
		if r, ok := s.st.Runs[id]; ok && r.Failures > 0 {
			next := ""
			if !r.RetryAfter.IsZero() {
				next = ", the next try is after " + r.RetryAfter.UTC().Format(time.RFC3339)
			}
			out = append(out, recon.Alert{Kind: "certificate-acme-failed:" + name, Detail: "ordering certificate " + name + " failed " + fmt.Sprint(r.Failures) + " times: " + r.LastError + next})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Kind < out[j].Kind })
	return out
}
