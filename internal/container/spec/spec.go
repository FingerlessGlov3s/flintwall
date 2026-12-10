// Package spec is one container as the core hands it to the manager: everything config says about
// it, with defaults applied, references resolved and its allocated numbers, and nothing the image
// says. It's plain data, so the core's Desired stays pure and the manager can be sent it as JSON.
// Secrets are references here, resolved by the manager at start and never written to disk.
package spec

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema"
	ct "flintwall.org/flintwall/internal/schema/container"
)

// Container is one /container row, ready to run.
type Container struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Disabled bool   `json:"disabled,omitempty"`
	Image    string `json:"image"`  // the reference with its digest
	Digest   string `json:"digest"` // what's pinned: an index or a manifest

	Command  []string `json:"command,omitempty"`
	Args     []string `json:"args,omitempty"`
	Workdir  string   `json:"workdir,omitempty"`
	Hostname string   `json:"hostname"`

	StartOnBoot   bool          `json:"start-on-boot"`
	RestartPolicy string        `json:"restart-policy"`
	RestartMax    int           `json:"restart-max"`
	Backoff       time.Duration `json:"restart-backoff"`
	BackoffMax    time.Duration `json:"restart-backoff-max"`
	StopSignal    string        `json:"stop-signal"`
	StopTimeout   time.Duration `json:"stop-timeout"`

	User       string   `json:"user,omitempty"` // as config has it; unset is the image's
	AllowRoot  bool     `json:"allow-root,omitempty"`
	Groups     []uint32 `json:"additional-groups,omitempty"`
	Userns     bool     `json:"userns"`
	IDBase     uint32   `json:"id-base,omitempty"` // first host id of its range, with Userns
	Caps       []string `json:"capabilities,omitempty"`
	NoNewPrivs bool     `json:"no-new-privileges"`
	Seccomp    string   `json:"seccomp"`

	ReadOnlyRoot bool  `json:"read-only-root"`
	TmpfsTmp     int64 `json:"tmpfs-tmp"`
	RootQuota    int64 `json:"root-quota"`

	CPUMicro    int64  `json:"cpu-max-micro"` // CPUs × 1,000,000
	CPUWeight   int64  `json:"cpu-weight"`
	CPUSet      string `json:"cpu-set,omitempty"`
	MemoryMax   int64  `json:"memory-max"`
	MemoryHigh  int64  `json:"memory-high,omitempty"`
	MemoryLow   int64  `json:"memory-low,omitempty"`
	SwapMax     int64  `json:"memory-swap-max"`
	OOMGroup    bool   `json:"oom-group"`
	OOMScoreAdj int64  `json:"oom-score-adj"`
	PidsMax     int64  `json:"pids-max"`
	NoFile      int64  `json:"nofile"`
	NoFileHard  int64  `json:"nofile-hard"`
	IOWeight    int64  `json:"io-weight,omitempty"`

	Net        *Net              `json:"network,omitempty"`
	DNS        []string          `json:"dns,omitempty"`
	DNSSearch  []string          `json:"dns-search,omitempty"`
	ExtraHosts []string          `json:"extra-hosts,omitempty"`
	Sysctl     map[string]string `json:"sysctl,omitempty"`

	Log    Log    `json:"log"`
	Health Health `json:"health"`

	// SigPolicy and SigKeys are the container's registry's signature-policy and the fingerprints of its
	// trusted-key values, which a start holds the image's record to. Empty: no registry row, or none
	// that asks. They are not part of what restarts a container: they are read at a start.
	SigPolicy string   `json:"signature-policy,omitempty"`
	SigKeys   []string `json:"trusted-keys,omitempty"`

	UpdatePolicy string        `json:"update-policy"`
	UpdateCheck  time.Duration `json:"update-check-interval"`
	UpdateWait   time.Duration `json:"update-health-wait"`

	Mounts []Mount `json:"mounts,omitempty"`
	// HeldVolumes are the dataset mounts of rows that are disabled: left out of Mounts, so not applied, but
	// not removed either, so their datasets are kept whatever keep-on-remove says.
	HeldVolumes []string `json:"held-volumes,omitempty"`
	// KeepRemovedVolumes is set by the manager, not by config: a mount row has gone from a commit that is
	// not yet final, so what it made is kept until the commit settles.
	KeepRemovedVolumes bool `json:"-"`
	Env    []Env   `json:"env,omitempty"`
}

// Net is a container's attachment.
// StartMark is what a container was started with, kept in its shim's record so a manager that restarts
// takes the container as running that and not the config it is sent next: a change committed while the
// manager was down then restarts it.
type StartMark struct {
	// Ver is the version of the manager's hashes: a mark of another version holds hashes this manager
	// would not make from the same config, so they are not compared.
	Ver int `json:"ver,omitempty"`
	// Hash and Live are the manager's hashes of what needs a restart and of what crun update changes.
	Hash   string `json:"hash"`
	Live   string `json:"live"`
	Digest string `json:"digest"`
	// Net is the network the container was attached with, which a later Detach must undo.
	Net *Net `json:"net,omitempty"`
}

type Net struct {
	Network  string       `json:"network"` // the /container/network's name
	Bridge   string       `json:"bridge"`
	Isolate  bool         `json:"isolate"`
	VLAN     int          `json:"vlan,omitempty"`
	HostEnd  string       `json:"host-end"` // ct<n>
	MAC      string       `json:"mac"`
	Address  netip.Addr   `json:"address,omitzero"`
	Prefix4  int          `json:"prefix4,omitempty"` // the bridge subnet's length
	Gateway4 netip.Addr   `json:"gateway4,omitzero"`
	Address6 netip.Addr   `json:"address6,omitzero"` // a literal, or a host part
	Follows  bool         `json:"follows,omitempty"` // Address6 is a host part
	Zone     string       `json:"zone"`
	Bridge6  []netip.Addr `json:"bridge6,omitempty"` // the bridge's global IPv6 addresses, for DNS
}

// Log is how the shim relays output.
type Log struct {
	Target    string `json:"target"`
	Tag       string `json:"tag"`
	Facility  string `json:"facility"`
	RateLimit int    `json:"rate-limit"`
	MaxLine   int    `json:"max-line"`
	Buffer    int    `json:"buffer"`
}

// Health is the check.
type Health struct {
	Probe       string        `json:"probe"`
	Command     []string      `json:"command,omitempty"`
	Port        int           `json:"port,omitempty"`
	Interval    time.Duration `json:"interval"`
	Timeout     time.Duration `json:"timeout"`
	Retries     int           `json:"retries"`
	StartPeriod time.Duration `json:"start-period"`
	Action      string        `json:"action"`
}

// Enabled says whether there's a check at all.
func (h Health) Enabled() bool {
	return (h.Probe == "exec" && len(h.Command) > 0) || (h.Probe == "tcp" && h.Port > 0)
}

// Mount is one /container/mount.
type Mount struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Destination string `json:"destination"`
	Type        string `json:"type"`
	Quota       int64  `json:"quota,omitempty"`
	Reservation int64  `json:"reservation,omitempty"`
	ReadOnly    bool   `json:"read-only,omitempty"`
	NoExec      bool   `json:"noexec"`
	TmpfsSize   int64  `json:"tmpfs-size,omitempty"`
	Owner       string `json:"owner,omitempty"`
	Mode        string `json:"mode"`
	Compression string `json:"compression,omitempty"`
	Recordsize  int64  `json:"recordsize,omitempty"`
	Keep        bool   `json:"keep-on-remove"`
}

// Env is one variable. Secret is a reference, resolved by the manager at start.
type Env struct {
	Name     string `json:"name"`
	Value    string `json:"value,omitempty"`
	Secret   string `json:"secret,omitempty"`
	Delivery string `json:"delivery,omitempty"`
}

// IDs are the numbers the identity allocator gave a container.
type IDs struct {
	Veth   uint32 // n of ct<n>
	Userns uint32 // n of its id range
}

// Build makes a container's spec from config. ids may be zero for a preview, which then has no host
// end or id range.
func Build(cfg *schema.Config, row schema.Row, ids IDs) (Container, error) {
	g := func(n string) schema.Value { return ct.Get(ct.Path, row, n) }
	items := func(n string) []string {
		var out []string
		for _, v := range g(n).Items() {
			out = append(out, v.Str())
		}
		return out
	}
	ref, ok := ct.ParseRef(g("image").Str())
	if !ok || ref.Digest == "" {
		return Container{}, fmt.Errorf("container %s: image isn't pinned by digest", g("name").Str())
	}
	c := Container{
		ID: row.ID, Name: g("name").Str(), Disabled: g("disabled").Bool(),
		Image: g("image").Str(), Digest: ref.Digest,
		Command: items("command"), Args: items("args"), Workdir: g("workdir").Str(), Hostname: g("hostname").Str(),
		StartOnBoot: g("start-on-boot").Bool(), RestartPolicy: g("restart-policy").Str(), RestartMax: int(g("restart-max").Int()),
		Backoff: dur(g("restart-backoff")), BackoffMax: dur(g("restart-backoff-max")),
		StopSignal: g("stop-signal").Str(), StopTimeout: dur(g("stop-timeout")),
		User: g("user").Str(), AllowRoot: g("allow-root").Bool(), Userns: g("userns").Str() == "auto",
		Caps: items("capabilities"), NoNewPrivs: g("no-new-privileges").Bool(), Seccomp: g("seccomp").Str(),
		ReadOnlyRoot: g("read-only-root").Bool(), TmpfsTmp: g("tmpfs-tmp").Int(), RootQuota: g("root-quota").Int(),
		CPUMicro: ct.ParseCPUs(g("cpu-max").Str()), CPUWeight: g("cpu-weight").Int(), CPUSet: g("cpu-set").Str(),
		MemoryMax: g("memory-max").Int(), MemoryHigh: g("memory-high").Int(), MemoryLow: g("memory-low").Int(),
		SwapMax: g("memory-swap-max").Int(), OOMGroup: g("oom-group").Bool(), OOMScoreAdj: g("oom-score-adj").Int(),
		PidsMax: g("pids-max").Int(), NoFile: g("nofile").Int(), NoFileHard: g("nofile-hard").Int(), IOWeight: g("io-weight").Int(),
		DNS: items("dns"), DNSSearch: items("dns-search"), ExtraHosts: items("extra-hosts"),
		Log: Log{Target: g("log-target").Str(), Tag: g("log-tag").Str(), Facility: g("syslog-facility").Str(),
			RateLimit: int(g("log-rate-limit").Int()), MaxLine: int(g("log-max-line").Int()), Buffer: int(g("log-buffer").Int())},
		Health: Health{Probe: g("health-probe").Str(), Command: items("health-command"), Port: int(g("health-port").Int()),
			Interval: dur(g("health-interval")), Timeout: dur(g("health-timeout")), Retries: int(g("health-retries").Int()),
			StartPeriod: dur(g("health-start-period")), Action: g("health-action").Str()},
		UpdatePolicy: g("update-policy").Str(), UpdateCheck: dur(g("update-check-interval")), UpdateWait: dur(g("update-health-wait")),
	}
	if reg, ok := ct.RegistryFor(cfg, ref); ok {
		c.SigPolicy = ct.Get(ct.RegistryPath, reg, "signature-policy").Str()
		for _, v := range ct.Get(ct.RegistryPath, reg, "trusted-key").Items() {
			if f := ct.KeyFingerprint(v.Str()); f != "" {
				c.SigKeys = append(c.SigKeys, f)
			}
		}
	}
	if c.Hostname == "" {
		c.Hostname = c.Name
	}
	if c.Log.Tag == "" {
		c.Log.Tag = "container/" + c.Name
	}
	for _, v := range g("additional-groups").Items() {
		c.Groups = append(c.Groups, uint32(v.Int()))
	}
	if c.Userns && ids.Userns > 0 {
		c.IDBase = uint32(schema.CTUsernsBase + uint64(ids.Userns)*schema.CTUsernsSize)
	}
	if kv := items("sysctl"); len(kv) > 0 {
		c.Sysctl = map[string]string{}
		for _, e := range kv {
			k, v, _ := strings.Cut(e, "=")
			c.Sysctl[k] = v
		}
	}
	if nr, br, ok := ct.NetworkBridge(cfg, row); ok {
		n := &Net{Network: nr.Get("name").Str(), Bridge: br, Isolate: ct.Get(ct.NetworkPath, nr, "isolate").Bool(),
			VLAN: int(nr.Get("vlan").Int()), MAC: g("mac-address").Str()}
		if ids.Veth > 0 {
			n.HostEnd = fmt.Sprintf("ct%d", ids.Veth)
		}
		if n.MAC == "" {
			n.MAC = StableMAC(row.ID)
		}
		n.Zone = zoneOf(cfg, br)
		if a, err := netip.ParseAddr(g("address").Str()); err == nil {
			n.Address = a
			for _, p := range ct.BridgeAddrs(cfg, br) {
				if p.Addr().Is4() && p.Masked().Contains(a) {
					n.Prefix4, n.Gateway4 = p.Bits(), p.Addr()
					break
				}
			}
		}
		if a, err := netip.ParseAddr(g("address6").Str()); err == nil {
			n.Address6, n.Follows = a, ct.HostPart(a)
		}
		for _, p := range ct.BridgeAddrs(cfg, br) {
			if p.Addr().Is6() && !p.Addr().IsLinkLocalUnicast() {
				n.Bridge6 = append(n.Bridge6, p.Addr())
			}
		}
		c.Net = n
	}
	for _, m := range cfg.Rows(ct.MountPath) {
		if m.Get("container").Str() != row.ID {
			continue
		}
		if m.Get("disabled").Bool() {
			if ct.Get(ct.MountPath, m, "type").Str() == "dataset" {
				c.HeldVolumes = append(c.HeldVolumes, m.ID)
			}
			continue
		}
		mg := func(n string) schema.Value { return ct.Get(ct.MountPath, m, n) }
		c.Mounts = append(c.Mounts, Mount{ID: m.ID, Name: mg("name").Str(), Destination: mg("destination").Str(), Type: mg("type").Str(),
			Quota: mg("quota").Int(), Reservation: mg("reservation").Int(), ReadOnly: mg("read-only").Bool(), NoExec: mg("noexec").Bool(),
			TmpfsSize: mg("tmpfs-size").Int(), Owner: mg("owner").Str(), Mode: mg("mode").Str(), Compression: mg("compression").Str(),
			Recordsize: mg("recordsize").Int(), Keep: mg("keep-on-remove").Bool()})
	}
	if c.Mounts != nil {
		// Shallower first, so a mount inside another lands on top of it.
		sort.SliceStable(c.Mounts, func(i, j int) bool {
			return strings.Count(c.Mounts[i].Destination, "/") < strings.Count(c.Mounts[j].Destination, "/")
		})
	}
	for _, e := range cfg.Rows(ct.EnvPath) {
		if e.Get("container").Str() != row.ID || e.Get("disabled").Bool() {
			continue
		}
		ev := Env{Name: e.Get("name").Str(), Value: e.Get("value").Str(), Secret: e.Get("secret").Str()}
		if ev.Secret != "" {
			ev.Delivery = ct.Get(ct.EnvPath, e, "delivery").Str()
		}
		c.Env = append(c.Env, ev)
	}
	slices.SortStableFunc(c.Env, func(a, b Env) int { return strings.Compare(a.Name, b.Name) })
	return c, nil
}

func dur(v schema.Value) time.Duration {
	d, _ := schema.ParseDuration(v.Str())
	return d
}

func zoneOf(cfg *schema.Config, ifname string) string {
	for _, r := range cfg.Rows("/firewall/zone") {
		if r.Get("disabled").Bool() {
			continue
		}
		for _, it := range r.Get("interfaces").Items() {
			if it.Str() == ifname {
				return r.Get("name").Str()
			}
		}
	}
	return ""
}

// StableMAC makes a locally administered unicast address from a row's id, so a container keeps its
// address for life and its neighbours' caches stay right across restarts.
func StableMAC(id string) string {
	var h uint64 = 14695981039346656037
	for i := 0; i < len(id); i++ {
		h ^= uint64(id[i])
		h *= 1099511628211
	}
	b := [6]byte{0x02}
	for i := 1; i < 6; i++ {
		b[i] = byte(h >> (8 * (i - 1)))
	}
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5])
}
