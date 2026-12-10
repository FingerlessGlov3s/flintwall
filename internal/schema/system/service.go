package system

import (
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/login"
	"flintwall.org/flintwall/internal/schema"
)

var algorithm = schema.Matching(128, `^[A-Za-z0-9@._+-]+$`, "must be an algorithm name, as ssh -Q lists them")

var netblock = schema.Matching(7, `^[0-9]{1,2}:[0-9]{1,3}$`, "must be <ipv4 bits>:<ipv6 bits>, such as 32:64").WithSample("32:64")

var startups = schema.Matching(20, `^[0-9]{1,5}(:[0-9]{1,3}:[0-9]{1,5})?$`, "must be start, or start:rate:full, such as 10:30:100").WithSample("10:30:100")

// penaltyTime is a PerSourcePenalties duration, 0 to a day.
var penaltyTime = schema.Duration(0, 24*time.Hour)

// CAKeyType is a CA's public key, as TrustedUserCAKeys takes it.
var CAKeyType = SSHKeyType

// HostCertType is an OpenSSH certificate line, kept whole.
var HostCertType = sample(schema.Canonical(65536, func(s string) (string, error) {
	k, err := login.ParseCertificate(s)
	if err != nil {
		return "", err
	}
	return k.Line(), nil
}), sampleHostCert)

// sampleHostCert is a host certificate for examples, from a throwaway CA for fw.example.net.
const sampleHostCert = "ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIIGobgF9lfpsLtRwV9kJ7gUUXjSTgr5ZD7PmW9JAqHkRAAAAINulal1ByrdkUpSvleHPuMP619x23odZyMzT8DkvqbC4AAAAAAAAAAAAAAACAAAACXRlc3QtaG9zdAAAABIAAAAOZncuZXhhbXBsZS5uZXQAAAAAAAAAAP//////////AAAAAAAAAAAAAAAAAAAAMwAAAAtzc2gtZWQyNTUxOQAAACAFBI7MGR1tTS4SOI6bqlKGRT2mnVfDQ3N7At/FukN3WQAAAFMAAAALc3NoLWVkMjU1MTkAAABAsjGncWa3ougWvTsgyuhaYEf+pbTGo2HXjwYKZpLyVDn5wRW7nfr870scskD95PuZqopk55kpfaEc4TjPm0vTCw=="

// RevokedKeyItem is one line of revoked-keys: a public key, or a whole KRL in base64.
var RevokedKeyItem = sample(schema.Canonical(1<<20, func(s string) (string, error) {
	if strings.Contains(s, " ") {
		k, err := login.ParsePublicKey(s)
		if err != nil {
			return "", err
		}
		return k.Line(), nil
	}
	if _, err := login.CheckRevokedKeys(s); err != nil {
		return "", err
	}
	return s, nil
}), SampleKey)

var aliasName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)

// SourceOrAlias is a prefix, an address as its /32 or /128, or a firewall alias's name, for
// allowed-from and password-auth-from (A-185).
var SourceOrAlias = sample(schema.Canonical(64, func(s string) (string, error) {
	if v, err := (schema.PrefixType{AllowBare: true}).Normalize(s); err == nil {
		return v.Str(), nil
	}
	if strings.ContainsAny(s, ".:/") || !aliasName.MatchString(s) {
		return "", errors.New("must be an IP prefix with no zone, such as 192.0.2.0/24 or 2001:db8::/32, or an alias's name")
	}
	return s, nil
}), "192.0.2.0/24")

// AddressOrInterface is an address, or an interface's name, whose addresses it follows (A-185).
var AddressOrInterface = sample(schema.Canonical(64, func(s string) (string, error) {
	if v, err := schema.IP.Normalize(s); err == nil {
		return v.Str(), nil
	}
	if _, err := schema.IfName.Normalize(s); err != nil || strings.ContainsAny(s, ":") {
		return "", errors.New("must be an IP address, or an interface's name")
	}
	return s, nil
}), "192.0.2.1")

// SSHService is the ssh management service (A-145).
var SSHService = schema.Object{
	Path: SSHServicePath, Title: "SSH", Kind: schema.Singleton,
	Help: "The SSH service: sshd, configured by the core. Who can reach it is the firewall zones' management, which this reads.",
	Fields: []schema.Field{
		{Name: "disabled", Type: schema.Bool, Default: false, Impact: live, Group: general, Help: "Keep the configuration, but don't run it. yes ends every SSH login and leaves the console and the web UI to reach the box."},
		{Name: "port", Type: schema.Set(schema.Int(1, 65535), 8), Default: []any{22}, Impact: live, Group: general,
			Help: "The ports sshd listens on. The firewall's management row follows."},
		{Name: "listen-address", Type: schema.Set(AddressOrInterface, 32), Impact: live, Group: general,
			Help: "Addresses sshd binds, or interfaces whose addresses it follows. Empty is every address. The firewall still decides who reaches them."},
		{Name: "allowed-from", Type: schema.Set(SourceOrAlias, 64), Impact: live, Group: general,
			Help: "Prefixes or aliases: narrows who in the allowed zones can log in, in sshd and in the firewall's management row. Empty is the whole zone."},
		{Name: "max-sessions", Type: schema.Int(1, 1000), Default: 20, Impact: live, Group: general,
			Help: "Logged-in SSH sessions at once, counted by the core."},
		{Name: "address-family", Type: schema.Enum("any", "inet", "inet6"), Default: "any", Impact: live, Group: general,
			Help: "Which families sshd listens on."},
		{Name: "password-auth", Type: schema.Bool, Default: true, Impact: live, Group: "Authentication",
			Help: "Passwords, checked against the login cache. Turn off once a key works."},
		{Name: "password-auth-from", Type: schema.Set(SourceOrAlias, 64), Impact: live, Group: "Authentication",
			Help: "Passwords only from these. Empty is everywhere allowed-from allows."},
		{Name: "pubkey-auth", Type: schema.Bool, Default: true, Impact: live, Group: "Authentication",
			Help: "Public keys and certificates."},
		{Name: "root-login", Type: schema.Enum("no", "key"), Default: "no", Impact: live, Group: "Authentication",
			Help: "key lets root log in over SSH with its keys in /system/user/root-key, never by password, for tests and scripts. An alarm stands while it's on, each root login is audited, and changing it needs a confirm."},
		{Name: "trusted-user-ca", Type: schema.Set(CAKeyType, 32), Impact: live, Group: "Authentication", Guard: schema.GuardLogin,
			Help: "CA keys whose user certificates log in as the user naming their principal. A CA key logs in as any user, so changing it needs a group that holds every permission, never an API token, and the current password from a web session."},
		{Name: "revoked-keys", Type: schema.List(RevokedKeyItem, 10000), Impact: live, Group: "Authentication", Guard: schema.GuardLogin,
			Help: "Keys that never log in: public keys, or one OpenSSH key revocation list in base64. Taking one out lets the key in again, so changing it needs a group that holds every permission, never an API token, and the current password from a web session."},
		{Name: "host-certificate", Type: HostCertType, Impact: live, Group: "Authentication",
			Help: "An OpenSSH certificate for one of the host keys."},
		{Name: "kex-algorithms", Type: schema.List(algorithm, 64), Impact: live, Group: "Algorithms",
			Help: "Key exchange. Empty is OpenSSH's default."},
		{Name: "ciphers", Type: schema.List(algorithm, 64), Impact: live, Group: "Algorithms",
			Help: "Ciphers. Empty is OpenSSH's default."},
		{Name: "macs", Type: schema.List(algorithm, 64), Impact: live, Group: "Algorithms",
			Help: "MACs. Empty is OpenSSH's default without hmac-sha1."},
		{Name: "host-key-types", Type: schema.Set(schema.Enum("ed25519", "ecdsa", "rsa"), 3), Default: []any{"ed25519", "rsa"}, Impact: live, Group: "Algorithms",
			Help: "Host keys, generated once and kept."},
		{Name: "required-rsa-size", Type: schema.Int(1024, 16384).In("bits"), Default: 2048, Impact: live, Group: "Algorithms",
			Help: "The smallest RSA key accepted."},
		{Name: "idle-timeout", Type: schema.Duration(0, 24*time.Hour), Default: "10m", Impact: live, Group: "Timers",
			Help: "sshd's backstop for an idle session. 0 is off. The CLI's own timer counts input only."},
		{Name: "client-alive-interval", Type: schema.Int(1, 60).In("s"), Default: 5, Impact: live, Group: "Timers",
			Help: "Seconds between dead-peer probes."},
		{Name: "client-alive-count-max", Type: schema.Int(1, 10), Default: 3, Impact: live, Group: "Timers",
			Help: "Probes missed before the session ends, which is what safe mode waits on."},
		{Name: "max-auth-tries", Type: schema.Int(1, 100), Default: 3, Impact: live, Group: "Timers",
			Help: "Attempts per connection."},
		{Name: "per-source-netblock-size", Type: netblock, Default: "32:64", Impact: live, Group: "Timers",
			Help: "How sshd groups sources for its own limits: an IPv6 /64 is one source."},
		{Name: "login-grace-time", Type: schema.Int(1, 600).In("s"), Default: 30, Impact: live, Group: "Timers",
			Help: "Seconds to finish logging in."},
		{Name: "log-level", Type: schema.Enum("QUIET", "FATAL", "ERROR", "INFO", "VERBOSE", "DEBUG"), Default: "INFO", Impact: live, Group: "Timers",
			Help: "How much sshd logs: QUIET to DEBUG. VERBOSE also records each login's key and the sources it penalises, which status shows. DEBUG can log sensitive detail, so use it briefly."},
		{Name: "max-startups", Type: startups, Default: "10:30:100", Impact: live, Group: "Limits",
			Help: "Connections not yet logged in: start:rate:full, refusing rate percent past start, and all past full."},
		{Name: "per-source-max-startups", Type: schema.Or(schema.Int(1, 10000), "unlimited"), Default: "unlimited", Impact: live, Group: "Limits",
			Help: "Connections not yet logged in from one source, by per-source-netblock-size. The lower of this and max-startups holds."},
		// PerSourcePenalties, all of it, as sshd_config(5) for 10.3 has it, with OpenSSH's own
		// defaults (A-186). Each penalty is time a source is refused for, accrued per event.
		{Name: "per-source-penalties", Type: schema.Bool, Default: true, Impact: live, Group: "Penalties",
			Help: "sshd's own penalties: a source that fails is refused for a while, before PAM is asked, beside the core's lockout."},
		{Name: "penalty-crash", Type: penaltyTime, Default: "90s", Impact: live, Group: "Penalties", Help: "For a client that makes sshd crash."},
		{Name: "penalty-authfail", Type: penaltyTime, Default: "5s", Impact: live, Group: "Penalties", Help: "For a client that disconnects after failing to log in."},
		{Name: "penalty-invaliduser", Type: penaltyTime, Default: "5s", Impact: live, Group: "Penalties", Help: "For trying a user that doesn't exist."},
		{Name: "penalty-noauth", Type: penaltyTime, Default: "1s", Impact: live, Group: "Penalties", Help: "For a client that disconnects without trying to log in."},
		{Name: "penalty-grace-exceeded", Type: penaltyTime, Default: "10s", Impact: live, Group: "Penalties", Help: "For a client that doesn't finish within login-grace-time."},
		{Name: "penalty-refuseconnection", Type: penaltyTime, Default: "10s", Impact: live, Group: "Penalties", Help: "For a client sshd's RefuseConnection refused."},
		{Name: "penalty-max", Type: penaltyTime, Default: "10m", Impact: live, Group: "Penalties", Help: "The longest a source is refused for, however much it accrues."},
		{Name: "penalty-min", Type: penaltyTime, Default: "15s", Impact: live, Group: "Penalties", Help: "Accrued before a source is refused at all."},
		{Name: "penalty-max-sources4", Type: schema.Int(1, 1<<24), Default: 65536, Impact: live, Group: "Penalties", Help: "IPv4 sources sshd keeps penalties for."},
		{Name: "penalty-max-sources6", Type: schema.Int(1, 1<<24), Default: 65536, Impact: live, Group: "Penalties", Help: "IPv6 sources sshd keeps penalties for."},
		{Name: "penalty-overflow", Type: schema.Enum("permissive", "deny-all"), Default: "permissive", Impact: live, Group: "Penalties",
			Help: "With max-sources4 full: permissive drops penalties early, and deny-all refuses every new source until some expire."},
		{Name: "penalty-overflow6", Type: schema.Enum("permissive", "deny-all"), Impact: live, Group: "Penalties",
			Help: "The same for IPv6. Unset is as penalty-overflow."},
		{Name: "per-source-penalty-exempt", Type: schema.Set(SourceOrAlias, 64), Impact: live, Group: "Penalties",
			Help: "Prefixes or aliases never penalised, such as a monitoring host."},
	},
	Status: []schema.StatusField{
		{Name: "state", Type: schema.StateWords("running=ok,disabled=off,failed=error"), Help: "running, disabled or failed."},
		{Name: "listening-on", Type: schema.List(schema.String(64), 0), Help: "Addresses and ports sshd has open."},
		{Name: "allowed-zones", Type: schema.List(schema.String(64).Suggesting("/firewall/zone", "name"), 0), Help: "Zones whose management names ssh."},
		{Name: "effective-prefixes", Type: schema.List(schema.String(256), 4096), Help: "What allowed-from leaves, as prefixes (an alias is shown as what it holds now, and as its name when it holds more than 4096), or the words the whole of and the zones when it is not set."},
		{Name: "active-sessions", Type: schema.Gauge("count"), Help: "Logged-in SSH sessions."},
		{Name: "host-key-fingerprints", Type: schema.List(schema.String(128), 0), Help: "SHA-256 fingerprints of the host keys."},
		{Name: "effective-kex", Type: schema.List(algorithm, 0), Help: "The key exchange algorithms sshd will offer, as sshd reports its running config."},
		{Name: "effective-ciphers", Type: schema.List(algorithm, 0), Help: "The ciphers sshd will offer."},
		{Name: "effective-macs", Type: schema.List(algorithm, 0), Help: "The MACs sshd will offer."},
		{Name: "effective-host-key-algorithms", Type: schema.List(algorithm, 0), Help: "The host key algorithms sshd will offer clients."},
		{Name: "effective-pubkey-algorithms", Type: schema.List(algorithm, 0), Help: "The public key algorithms sshd accepts from clients."},
		{Name: "config-file", Type: schema.String(1 << 20), Help: "The generated sshd_config, as written."},
		{Name: "effective-penalties", Type: schema.String(1024), Help: "PerSourcePenalties as sshd -T has it."},
		{Name: "penalised-sources", Type: schema.List(schema.String(256), 0), Help: "The sources sshd last penalised, latest first, with how long and why, from its log: it says so at log-level VERBOSE."},
		{Name: "penalty-drops", Type: schema.Counter("count"), Help: "Connections sshd dropped for a penalty, in the part of its log read."},
	},
	Actions: []schema.Action{
		{Name: "regenerate-host-keys", Impact: schema.ImpactDisrupts, Scope: schema.ScopeObject, Help: "Adds new host keys beside the old, or with remove-old removes all but the newest.", Args: []schema.Field{
			{Name: "remove-old", Type: schema.Bool, Default: false, Help: "Remove the older keys of each type."},
		}},
	},
	Validate: func(c *schema.RowCheck) {
		if !c.Get("password-auth").Bool() && !c.Get("pubkey-auth").Bool() {
			c.Error("E-SSH-1", "password-auth", "no-method", "with password-auth=no and pubkey-auth=no, nobody can log in")
		}
		nb := strings.Split(c.Get("per-source-netblock-size").Str(), ":")
		if len(nb) == 2 {
			v4, _ := strconv.Atoi(nb[0])
			v6, _ := strconv.Atoi(nb[1])
			if v4 < 1 || v4 > 32 || v6 < 1 || v6 > 128 {
				c.Error("E-SSH-2", "per-source-netblock-size", "range", "must be 1 to 32 bits for IPv4 and 1 to 128 for IPv6")
			}
		}
		if ka := c.Get("kex-algorithms").Items(); len(ka) > 0 && !slices.ContainsFunc(ka, func(v schema.Value) bool {
			s := v.Str()
			return strings.HasPrefix(s, "mlkem") || strings.HasPrefix(s, "sntrup")
		}) {
			c.Warn("W-SSH-1", "kex-algorithms", "post-quantum", "leaves out every post-quantum hybrid, such as mlkem768x25519-sha256")
		}
		for _, p := range c.Get("allowed-from").Items() {
			if pr, err := netip.ParsePrefix(p.Str()); err == nil && pr.Bits() == 0 {
				c.Warn("W-SSH-2", "allowed-from", "everywhere", p.Str()+" does nothing beyond the zone")
			}
		}
		// An alias named here has to be one: sshd's Match and the firewall's row both use it.
		for _, field := range []string{"allowed-from", "password-auth-from", "per-source-penalty-exempt"} {
			for _, it := range c.Get(field).Items() {
				if _, err := netip.ParsePrefix(it.Str()); err == nil {
					continue
				}
				if !aliasNamed(c.Config, it.Str()) {
					c.Error("E-SSH-6", field, "alias", "no alias is called "+it.Str())
				}
			}
		}
		for _, it := range c.Get("listen-address").Items() {
			if _, err := netip.ParseAddr(it.Str()); err == nil {
				continue
			}
			if !interfaceNamed(c.Config, it.Str()) {
				c.Warn("W-SSH-3", "listen-address", "no-interface", "no row defines "+it.Str()+", so sshd listens there only once an interface of this name has addresses")
			}
		}
		items := c.Get("revoked-keys").Items()
		for _, it := range items {
			if !strings.Contains(it.Str(), " ") && len(items) > 1 {
				c.Error("E-SSH-3", "revoked-keys", "one-krl", "a key revocation list must be the only item")
			}
		}
		if hc := c.Get("host-certificate").Str(); hc != "" {
			k, err := login.ParseCertificate(hc)
			if err == nil {
				short := map[string]string{"ssh-ed25519-cert-v01@openssh.com": "ed25519", "ssh-rsa-cert-v01@openssh.com": "rsa"}[k.Type]
				if short == "" {
					short = "ecdsa"
				}
				if !slices.ContainsFunc(c.Get("host-key-types").Items(), func(v schema.Value) bool { return v.Str() == short }) {
					c.Error("E-SSH-4", "host-certificate", "host-key", "certifies a "+short+" key, which isn't in host-key-types")
				}
			}
		}
		if c.Get("password-auth").Bool() && anyFullUserHasKey(c.Config) {
			c.Notice("N-SSH-1", "password-auth", "key-exists", "an administrator has a key now: turn passwords off, as advised")
		}
		// Root's login (A-300): with no key it lets nobody in, and while it's on it says so.
		if c.Get("root-login").Str() == "key" {
			if !c.Get("pubkey-auth").Bool() {
				c.Warn("W-SSH-5", "root-login", "no-pubkey", "is key, and pubkey-auth=no, so root can't log in")
			} else if !anyRootKey(c.Config) {
				c.Warn("W-SSH-4", "root-login", "no-key", "is key, and /system/user/root-key has no enabled key, so root can't log in yet")
			}
			c.Notice("N-SSH-2", "root-login", "on", "root can log in over SSH by key, from each key's allowed-from, while this is on: an alarm says so, and each root login is audited")
		} else if anyRootKey(c.Config) {
			c.Notice("N-SSH-3", "root-login", "keys-unused", "/system/user/root-key has keys, which do nothing while root-login=no")
		}
	},
}

// anyRootKey says whether root has an enabled key.
func anyRootKey(cfg *schema.Config) bool {
	for _, k := range cfg.Rows(RootKeyPath) {
		if !k.Get("disabled").Bool() {
			return true
		}
	}
	return false
}

func anyFullUserHasKey(cfg *schema.Config) bool {
	for _, k := range cfg.Rows(SSHKeyPath) {
		if k.Get("disabled").Bool() {
			continue
		}
		if u, ok := cfg.Row(UserPath, k.Get("user").Str()); ok && !u.Get("disabled").Bool() && u.Get("group").Str() == "full" {
			return true
		}
	}
	return false
}

// Lint is the whole-config rules for /system.
func Lint(c *schema.LintCheck) {
	// No enabled full user would remain: once a box has users, losing the last
	// administrator leaves only root on the console.
	full := func(cfg *schema.Config) int {
		n := 0
		if cfg == nil {
			return 0
		}
		for _, u := range cfg.Rows(UserPath) {
			if u.Get("group").Str() == "full" && !u.Get("disabled").Bool() {
				n++
			}
		}
		return n
	}
	if full(c.Previous) > 0 && full(c.Config) == 0 && len(c.Config.Rows(UserPath)) > 0 {
		c.Error(schema.Problem{Code: "E-USER-4", Path: UserPath, Rule: "last-admin",
			Message: "no enabled user in the full group would remain"})
	}
	ssh := singletonRow(c.Config, SSHServicePath)
	if v := ssh.Get("password-auth"); !v.IsZero() && !v.Bool() {
		if !anyFullUserHasKey(c.Config) && len(ssh.Get("trusted-user-ca").Items()) == 0 {
			c.Error(schema.Problem{Code: "E-SSH-5", Path: SSHServicePath, Field: "password-auth", Rule: "no-key",
				Message: "with password-auth=no, no enabled administrator has a key or a CA, so only the console could log in"})
		}
	}
}

// aliasNamed says whether a firewall alias of this name exists.
func aliasNamed(cfg *schema.Config, name string) bool {
	for _, r := range cfg.Rows("/firewall/alias-list") {
		if r.Get("name").Str() == name {
			return true
		}
	}
	return false
}

// interfaceNamed says whether a row of any interface type has this name.
func interfaceNamed(cfg *schema.Config, name string) bool {
	for _, p := range cfg.Paths() {
		if !strings.HasPrefix(p, "/interface/") {
			continue
		}
		for _, r := range cfg.Rows(p) {
			if r.Get("name").Str() == name || r.Get("default-name").Str() == name {
				return true
			}
		}
	}
	return false
}
