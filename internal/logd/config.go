package logd

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Config is everything logd does, as the core last gave it. It's kept on the state dataset, so logd
// starts with it and keeps it with the core stopped.
type Config struct {
	// Revision is the core's commit this came from, for status. 0 is logd's own defaults.
	Revision int `json:"revision"`
	// Hostname goes in every remote message. Empty is the kernel's.
	Hostname string `json:"hostname,omitempty"`
	// Precision is seconds, milliseconds or microseconds, for formats with fractions.
	Precision string `json:"timestamp-precision,omitempty"`
	// Kernel says whether /dev/kmsg is read.
	Kernel bool `json:"kernel-messages"`
	// SrcAddress is the default for remote actions: an address, or an interface's name.
	SrcAddress string `json:"src-address,omitempty"`
	// Retention removes rotated disk files older than this. 0 keeps them until rotation does.
	Retention Duration `json:"retention,omitempty"`
	// NflogGroup is the firewall's log group, or -1 for none (log-target=kernel).
	NflogGroup int `json:"nflog-group"`
	// Version is the image's, for CEF's header.
	Version string `json:"version,omitempty"`
	// Programs map a syslog tag to a topic, beyond the built-in table.
	Programs map[string]string `json:"programs,omitempty"`
	// RuleActions are what each firewall rule does, by the name its log prefix carries, as NFLOG
	// carries no verdict. A name two rules share with different actions is left out.
	RuleActions map[string]string `json:"rule-actions,omitempty"`
	Actions     []Action          `json:"actions"`
	Rules       []Rule            `json:"rules"`
}

// Duration is a time.Duration that's text in JSON, in Go's form, such as 720h0m0s.
type Duration time.Duration

// MarshalJSON writes Go's form.
func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(time.Duration(d).String()) }

// UnmarshalJSON reads Go's form, or a number of seconds.
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if json.Unmarshal(b, &s) == nil {
		v, err := time.ParseDuration(s)
		if err != nil {
			return err
		}
		*d = Duration(v)
		return nil
	}
	var n int64
	if err := json.Unmarshal(b, &n); err != nil {
		return err
	}
	*d = Duration(time.Duration(n) * time.Second)
	return nil
}

// Action is where messages go.
type Action struct {
	Name   string `json:"name"`
	Target string `json:"target"` // memory, disk, remote
	// Memory
	MemoryLines int `json:"memory-lines,omitempty"`
	// Disk
	DiskFileName  string `json:"disk-file-name,omitempty"`
	DiskMaxSize   int64  `json:"disk-max-size,omitempty"`
	DiskFileCount int    `json:"disk-file-count,omitempty"`
	// Remote
	Remote           string `json:"remote,omitempty"`
	RemotePort       int    `json:"remote-port,omitempty"`
	Protocol         string `json:"remote-protocol,omitempty"`   // udp, tcp, tls
	Format           string `json:"remote-log-format,omitempty"` // rfc3164, rfc5424, cef, gelf
	SrcAddress       string `json:"src-address,omitempty"`
	CheckCertificate bool   `json:"check-certificate"`
	// CAPEM is the CA to trust, as PEM. Empty is the system's.
	CAPEM         string `json:"ca-pem,omitempty"`
	TLSServerName string `json:"tls-server-name,omitempty"`
	Facility      int    `json:"syslog-facility"`
	UDPMaxSize    int    `json:"udp-max-size,omitempty"`
	QueueSize     int    `json:"queue-size,omitempty"`
	QueueToDisk   bool   `json:"queue-to-disk"`
	QueueDiskMax  int64  `json:"queue-disk-max,omitempty"`
	// Rate limiting, at the action
	RateLimit      int  `json:"rate-limit,omitempty"`
	RateLimitBurst int  `json:"rate-limit-burst,omitempty"`
	Disabled       bool `json:"disabled"`
}

// Rule sends messages to an action.
type Rule struct {
	// ID names the rule in status: the row's id.
	ID string `json:"id"`
	// Topics: empty is all. A topic with ! in front excludes it.
	Topics   []string `json:"topics,omitempty"`
	Severity Severity `json:"severity"`
	Action   string   `json:"action"`
	// Facility overrides the action's, or is -1.
	Facility int  `json:"syslog-facility"`
	Disabled bool `json:"disabled"`
}

var nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
var fileRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// Defaults are logd's own, before the core has ever given it a config, and what the core sends with
// default-rules on: a memory ring for everything but the firewall, the firewall in its own ring so a
// scan can't push system messages out, and everything but the firewall and connections to disk, so
// what happened survives a reboot. The disk's three topics come first in system.md's first-boot rules.
func Defaults() Config {
	return Config{Kernel: true, NflogGroup: 0, Precision: "milliseconds",
		Actions: DefaultActions(), Rules: DefaultRules()}
}

// DefaultActions are the built-in actions.
func DefaultActions() []Action {
	return []Action{
		{Name: "memory", Target: "memory", MemoryLines: 1000},
		{Name: "firewall", Target: "memory", MemoryLines: 1000},
		{Name: "disk", Target: "disk", DiskFileName: "log", DiskMaxSize: 10 << 20, DiskFileCount: 5},
	}
}

// DefaultRules are the built-in rules.
func DefaultRules() []Rule {
	return []Rule{
		{ID: "default-memory", Topics: []string{"!firewall", "!connection"}, Severity: Info, Action: "memory", Facility: -1},
		{ID: "default-firewall", Topics: []string{"firewall"}, Severity: Debug, Action: "firewall", Facility: -1},
		{ID: "default-disk", Topics: []string{"!firewall", "!connection"}, Severity: Info, Action: "disk", Facility: -1},
	}
}

// Normalize fills in what an action leaves out, as the schema's defaults would.
func (c *Config) Normalize() {
	if c.Precision == "" {
		c.Precision = "milliseconds"
	}
	for i := range c.Actions {
		a := &c.Actions[i]
		switch a.Target {
		case "memory":
			if a.MemoryLines == 0 {
				a.MemoryLines = 1000
			}
		case "disk":
			if a.DiskFileName == "" {
				a.DiskFileName = "log"
			}
			if a.DiskMaxSize == 0 {
				a.DiskMaxSize = 10 << 20
			}
			if a.DiskFileCount == 0 {
				a.DiskFileCount = 5
			}
		case "remote":
			if a.Protocol == "" {
				a.Protocol = "udp"
			}
			if a.Format == "" {
				a.Format = "rfc5424"
			}
			if a.RemotePort == 0 {
				a.RemotePort = 514
				if a.Protocol == "tls" {
					a.RemotePort = 6514
				}
			}
			if a.UDPMaxSize == 0 {
				a.UDPMaxSize = 2048
			}
			if a.QueueSize == 0 {
				a.QueueSize = 10000
			}
			if a.QueueDiskMax == 0 {
				a.QueueDiskMax = 256 << 20
			}
		}
		if a.RateLimit > 0 && a.RateLimitBurst == 0 {
			a.RateLimitBurst = 10 * a.RateLimit
		}
	}
}

// Validate refuses a config logd can't carry out. The core's schema checks the same things first, so
// this is a backstop: a config that fails here is refused whole, and the last good one stays.
func (c *Config) Validate() error {
	var errs []error
	switch c.Precision {
	case "seconds", "milliseconds", "microseconds":
	default:
		errs = append(errs, fmt.Errorf("timestamp-precision %q", c.Precision))
	}
	if c.NflogGroup < -1 || c.NflogGroup > 65535 {
		errs = append(errs, fmt.Errorf("nflog-group %d", c.NflogGroup))
	}
	names := map[string]bool{}
	files := map[string]string{}
	for _, a := range c.Actions {
		if !nameRe.MatchString(a.Name) {
			errs = append(errs, fmt.Errorf("action name %q", a.Name))
		}
		if names[a.Name] {
			errs = append(errs, fmt.Errorf("two actions are called %s", a.Name))
		}
		names[a.Name] = true
		switch a.Target {
		case "memory":
			if a.MemoryLines < 1 || a.MemoryLines > 65535 {
				errs = append(errs, fmt.Errorf("action %s: memory-lines %d", a.Name, a.MemoryLines))
			}
		case "disk":
			if !fileRe.MatchString(a.DiskFileName) {
				errs = append(errs, fmt.Errorf("action %s: disk-file-name %q", a.Name, a.DiskFileName))
			}
			if other, ok := files[a.DiskFileName]; ok {
				errs = append(errs, fmt.Errorf("actions %s and %s write the same file", other, a.Name))
			}
			files[a.DiskFileName] = a.Name
			if a.DiskMaxSize < 64<<10 || a.DiskFileCount < 1 || a.DiskFileCount > 65535 {
				errs = append(errs, fmt.Errorf("action %s: disk-max-size or disk-file-count out of range", a.Name))
			}
		case "remote":
			if a.Remote == "" {
				errs = append(errs, fmt.Errorf("action %s: remote is required", a.Name))
			}
			if a.RemotePort < 1 || a.RemotePort > 65535 {
				errs = append(errs, fmt.Errorf("action %s: remote-port %d", a.Name, a.RemotePort))
			}
			switch a.Protocol {
			case "udp", "tcp", "tls":
			default:
				errs = append(errs, fmt.Errorf("action %s: remote-protocol %q", a.Name, a.Protocol))
			}
			switch a.Format {
			case "rfc3164", "rfc5424", "cef", "gelf":
			default:
				errs = append(errs, fmt.Errorf("action %s: remote-log-format %q", a.Name, a.Format))
			}
			if a.UDPMaxSize < 480 || a.UDPMaxSize > 65000 {
				errs = append(errs, fmt.Errorf("action %s: udp-max-size %d", a.Name, a.UDPMaxSize))
			}
			if a.QueueSize < 1 {
				errs = append(errs, fmt.Errorf("action %s: queue-size %d", a.Name, a.QueueSize))
			}
			if a.QueueToDisk && a.Protocol == "udp" {
				errs = append(errs, fmt.Errorf("action %s: queue-to-disk needs tcp or tls", a.Name))
			}
			if a.CAPEM != "" {
				if !x509.NewCertPool().AppendCertsFromPEM([]byte(a.CAPEM)) {
					errs = append(errs, fmt.Errorf("action %s: ca-pem holds no certificate", a.Name))
				}
			}
		default:
			errs = append(errs, fmt.Errorf("action %s: target %q", a.Name, a.Target))
		}
		if a.Facility < 0 || a.Facility >= len(FacilityNames) {
			errs = append(errs, fmt.Errorf("action %s: syslog-facility %d", a.Name, a.Facility))
		}
		if a.RateLimit < 0 || a.RateLimitBurst < 0 {
			errs = append(errs, fmt.Errorf("action %s: rate-limit", a.Name))
		}
	}
	for _, r := range c.Rules {
		if !names[r.Action] {
			errs = append(errs, fmt.Errorf("rule %s: no action %q", r.ID, r.Action))
		}
		for _, t := range r.Topics {
			if !KnownTopic(strings.TrimPrefix(t, "!")) {
				errs = append(errs, fmt.Errorf("rule %s: unknown topic %q", r.ID, t))
			}
		}
		if r.Facility < -1 || r.Facility >= len(FacilityNames) {
			errs = append(errs, fmt.Errorf("rule %s: syslog-facility %d", r.ID, r.Facility))
		}
	}
	return errors.Join(errs...)
}

// Hash names a config, so the core can tell whether logd has the one it means.
func (c *Config) Hash() string {
	b, _ := json.Marshal(c)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:12])
}

// actionByName finds an action.
func (c *Config) actionByName(n string) (Action, bool) {
	for _, a := range c.Actions {
		if a.Name == n {
			return a, true
		}
	}
	return Action{}, false
}

// configFile is where the config is kept, in the state directory.
const configFile = "config.json"

// LoadConfig reads the kept config. A missing one is logd's defaults, with ok false.
func LoadConfig(stateDir string) (c Config, ok bool, err error) {
	b, err := os.ReadFile(filepath.Join(stateDir, configFile))
	return ParseConfig(b, err)
}

// ParseConfig is LoadConfig for a kept config read some other way: b and err are the read's.
func ParseConfig(b []byte, err error) (c Config, ok bool, _ error) {
	if errors.Is(err, os.ErrNotExist) {
		return Defaults(), false, nil
	}
	if err != nil {
		return Defaults(), false, err
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return Defaults(), false, fmt.Errorf("%s: %w", configFile, err)
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		return Defaults(), false, fmt.Errorf("%s: %w", configFile, err)
	}
	return c, true, nil
}

// SaveConfig keeps a config, atomically and durably, before it's used: a config logd acted on is
// always the one it starts with next.
func SaveConfig(stateDir string, c Config) error {
	b, err := c.Kept()
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(stateDir, configFile), b)
}

// Kept is the config as it is kept on disk.
func (c Config) Kept() ([]byte, error) {
	b, err := json.MarshalIndent(c, "", "\t")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// writeAtomic writes a file by a temporary one, synced, then renamed, then the directory synced.
func writeAtomic(path string, data []byte) error {
	tmp := path + ".new"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}
