package system

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"

	"flintwall.org/flintwall/internal/auth"
	"flintwall.org/flintwall/internal/login"
	"flintwall.org/flintwall/internal/schema"
)

// Paths, so nothing else has to spell them.
const (
	UserPath         = "/system/user"
	UserSettingsPath = "/system/user/settings"
	SSHKeyPath       = "/system/user/ssh-key"
	RootKeyPath      = "/system/user/root-key"
	SessionPath      = "/system/user/session"
	SSHServicePath   = "/system/service/ssh"
)

// Reserved account names: the system's own, which a Flintwall user can't take over.
var Reserved = []string{
	"root", "bin", "daemon", "adm", "lp", "sync", "shutdown", "halt", "mail", "news", "uucp", "operator",
	"man", "postmaster", "cron", "ftp", "sshd", "at", "squid", "xfs", "games", "cyrus", "vpopmail",
	"ntp", "smmsp", "guest", "nobody", "chrony", "dnsmasq", "kea", "unbound", "bird", "usbmux", "flintwall", "flintauth", "flintlog", "flintwall-ctr", "flintiperf",
	"flintcap", "flintconn", "flintweb", "flintwall-update", "flintwall-notify", "radvd", "dhcpcd",
	"system", "admin-recovery",
}

const (
	live    = schema.Live
	general = "General"
	login_  = "Login"
)

var userName = schema.Matching(32, `^[a-z][a-z0-9_.-]*$`,
	"must be 1 to 32 lowercase letters, digits, _, . and -, starting with a letter")

// groupName is a user's group: a built-in's name or a row's, checked against the config by Validate.
var groupName = func() schema.StringType {
	t := schema.Matching(32, `^[a-z][a-z0-9_.-]*$`, "must be a group's name")
	t.Sample = "full"
	return t
}()

// A principal is written after the options of an authorized-principals line: a comma, a space or a quote
// ends it or its field, a # starts a comment that the daemon cuts the line at (measured: a certificate naming
// "a#b" is refused and one naming "a" is taken), and a control character (a NUL cuts the line short in the daemon's C string) or
// a space of Unicode's can't be told from what it is not, so none of them is taken (HOSTILE-TYPES-READ-1).
var principal = schema.Matching(256, `^[^,\s"#\p{C}\p{Z}]+$`, "must be a principal with no spaces, commas, quotes, # or control characters")

var sourcePrefixes = schema.Set(schema.PrefixType{AllowBare: true}, 64)

// passwordCheck enforces /system/user/settings when a password is set: the length, the
// kinds of character, and not containing the user's own name.
func passwordCheck(cfg *schema.Config, row schema.Row, plain []byte) error {
	set := singletonRow(cfg, UserSettingsPath)
	get := func(name string) schema.Value {
		if v := set.Get(name); !v.IsZero() {
			return v
		}
		return Default(&UserSettings, name)
	}
	if strings.ContainsAny(string(plain), "\r\n\x00") {
		return errors.New("must be one line")
	}
	if n := int64(len([]rune(string(plain)))); n < get("minimum-password-length").Int() {
		return fmt.Errorf("must be at least %d characters, as /system/user/settings minimum-password-length says", get("minimum-password-length").Int())
	}
	var kinds [4]bool
	for _, r := range string(plain) {
		switch {
		case unicode.IsDigit(r):
			kinds[0] = true
		case unicode.IsLower(r):
			kinds[1] = true
		case unicode.IsUpper(r):
			kinds[2] = true
		default:
			kinds[3] = true
		}
	}
	have := 0
	for _, k := range kinds {
		if k {
			have++
		}
	}
	if int64(have) < get("minimum-categories").Int() {
		return fmt.Errorf("must have at least %d of digits, lowercase, uppercase and symbols", get("minimum-categories").Int())
	}
	if name := row.Get("name").Str(); get("reject-username-in-password").Bool() && name != "" &&
		strings.Contains(strings.ToLower(string(plain)), strings.ToLower(name)) {
		return errors.New("must not contain the user's name")
	}
	return nil
}

// Default is a field's default from its declaration. A package variable hasn't been through
// NewRegistry, which is what fills in DefaultValue, so this normalises it here.
func Default(o *schema.Object, name string) schema.Value {
	f := o.Field(name)
	if f == nil || f.Default == nil {
		return schema.Value{}
	}
	v, _ := f.Type.Normalize(f.Default)
	return v
}

func singletonRow(cfg *schema.Config, path string) schema.Row {
	if cfg != nil {
		if r, ok := cfg.Row(path, schema.SingletonID); ok {
			return r
		}
	}
	return schema.NewRow(schema.SingletonID, "")
}

// Password is a user's password. What's stored is its argon2id hash, in the secret store,
// so config and history only ever hold a reference. An export made with show-secrets carries the
// hash, never a plain password, and its import stores the hash as it is (A-5730); a restore whose
// password isn't on the box keeps the box's own for the same user (A-5732).
var Password = schema.SecretType{Hash: login.HashPassword, Verify: login.VerifyPassword, CheckConfig: passwordCheck,
	CarryHash: carriedPasswordHash, KeepLocal: true}

// carriedPasswordHash checks a password hash read back from an export: an argon2id hash with
// parameters this box will compute, as a login checks it. The message never quotes the value.
func carriedPasswordHash(stored []byte) error {
	if !login.ValidHash(string(stored)) {
		return errors.New("must be a password hash as /export show-secrets writes it (argon2id), or the password itself without hash: in front")
	}
	return nil
}

// User is one local account (A-124).
var User = schema.Object{
	Path: UserPath, Title: "Users", Kind: schema.Collection, Key: "name",
	Help:     "Local accounts. Each has a group, a password or keys, and the addresses it may log in from.",
	Allocate: []schema.PoolName{schema.PoolUID},
	Fields: []schema.Field{
		{Name: "name", Type: userName, Required: true, Impact: live, Group: general,
			Help: "The account's name, as it logs in."},
		{Name: "group", Type: groupName, Required: true, Impact: live, Group: general,
			Help: "A built-in group (full can do everything, read can only read) or one of /system/user/group. Applies at the next check, including in open sessions."},
		{Name: "password", Type: Password, Impact: live, Group: login_,
			Help: "Stored as an argon2id hash. Given with no value, the CLI asks with no echo."},
		{Name: "allowed-address", Type: sourcePrefixes, Required: true, Impact: live, Group: login_,
			Help: "The prefixes this account may log in from, on every channel but the console. A bare address is a /32 or /128."},
		{Name: "principals", Type: schema.Set(principal, 32), Impact: live, Group: login_,
			Help: "Certificate principals that log in as this user. Empty means the user's name."},
		{Name: "inactivity-timeout", Type: schema.Duration(time.Minute, 24*time.Hour), Default: "10m", Impact: live, Group: login_,
			Help: "How long a session may sit with no input before the inactivity policy applies."},
		{Name: "inactivity-policy", Type: schema.Enum("none", "logout"), Default: "logout", Impact: live, Group: login_,
			Help: "What happens after inactivity-timeout."},
		{Name: "must-change-password", Type: schema.Bool, Default: false, Impact: live, Group: login_,
			Help: "Forces a new password at the next password login: the session may do nothing but set-password on its own row until it has. Cleared when the password is set."},
		{Name: "totp-required", Type: schema.Bool, Default: false, Impact: live, Group: login_,
			Help: "A password login must give a TOTP code, and enrol first if it hasn't. A key or an API token is enough alone."},
		{Name: "disabled", Type: schema.Bool, Default: false, Impact: live, Group: general,
			Help: "No logins, and open sessions end."},
	},
	Status: []schema.StatusField{
		{Name: "password", Type: schema.Bool, Help: "Whether a password is set. The hash is never returned."},
		{Name: "totp", Type: schema.Enum("none", "pending", "enrolled", "unreadable"), Help: "The user's TOTP enrolment: pending until confirmed with a code."},
		{Name: "totp-enrolled", Type: schema.Time, Help: "When TOTP was confirmed. Left out until it is."},
		{Name: "recovery-codes-left", Type: schema.Gauge("count"), Help: "Unused recovery codes."},
		{Name: "uid", Type: schema.ID, Help: "The account's number."},
		{Name: "password-changed", Type: schema.Time, Help: "When the password was last set. Left out until it has been."},
		{Name: "last-logged-in", Type: schema.Time, Help: "The last good login. Left out until there has been one."},
		{Name: "last-login-from", Type: schema.String(64), Help: "Where from, and on which channel."},
		{Name: "previous-login", Type: schema.String(128), Help: "The login before the last, when and where from, which the login summary shows."},
		{Name: "failed-logins", Type: schema.Gauge("count"), Help: "Failures counted now, from every source."},
		{Name: "locked-until", Type: schema.String(256), Help: "Each source locked out, and until when."},
	},
	Actions: []schema.Action{
		{Name: "set-password", TokenNotOwn: true, OwnRow: true, Needs: "write", Also: []schema.Need{{Perm: "user-admin"}}, Scope: schema.ScopeRow, Help: "Sets a password, enforcing /system/user/settings. Your own needs no permission but your current password; another user's needs write on /system/user, user-admin, and a group that holds everything theirs gives. An API token may set another user's password when it holds user-admin, never its own user's. Clears must-change-password.", Args: []schema.Field{
			{SecretText: true, Name: "password", Type: schema.String(256), Required: true, Help: "The new password. Never logged or shown."},
			{SecretText: true, Name: "current-password", Type: schema.String(256), Help: "Your current password: for your own row, and from a web session for another user who reaches a shell. A wrong one counts as a failed login from here. Never logged or shown."},
			currentCode}},
		{Name: "expire-password", TokenNotOwn: true, Needs: "write", Also: []schema.Need{{Perm: "user-admin"}}, Scope: schema.ScopeRow, Help: "Sets must-change-password, so the user is held to set-password at their next password login. Needs user-admin, and a group that holds everything theirs gives."},
		{Name: "unlock", Scope: schema.ScopeRow, Help: "Clears this user's lockouts, from every source."},
		{Name: "enrol-totp", OwnRow: true, OwnRowOnly: true, NoToken: true, Scope: schema.ScopeRow, Help: "Your own row only: makes a TOTP secret and shows it once, with its otpauth URI. Nothing changes until confirm-totp.", Args: []schema.Field{currentPassword, currentCode}},
		{Name: "confirm-totp", OwnRow: true, OwnRowOnly: true, NoToken: true, Scope: schema.ScopeRow, Help: "Your own row only: turns TOTP on with a code from the app, and shows 10 single-use recovery codes once.", Args: []schema.Field{
			{SecretText: true, Name: "code", Type: schema.String(16), Required: true, Help: "The six digits the app shows now."}}},
		{Name: "disable-totp", OwnRow: true, OwnRowOnly: true, NoToken: true, Impact: schema.ImpactDestroys, Scope: schema.ScopeRow, Help: "Your own row only: turns TOTP off, unless totp-required is set.", Args: []schema.Field{currentPassword, currentCode}},
		{Name: "new-recovery-codes", OwnRow: true, OwnRowOnly: true, NoToken: true, Scope: schema.ScopeRow, Help: "Your own row only: 10 new recovery codes, retiring the old ones.", Args: []schema.Field{currentPassword, currentCode}},
		{Name: "reset-totp", Needs: "user-admin", NoToken: true, Impact: schema.ImpactDestroys, Scope: schema.ScopeRow, Help: "Removes a user's TOTP enrolment, as when a phone is lost. Needs user-admin, and a group that holds everything theirs gives. From a web session, for a user who reaches a shell, give your current password too.", Args: []schema.Field{currentPassword}},
	},
	Validate: func(c *schema.RowCheck) {
		if slices.Contains(Reserved, c.Get("name").Str()) {
			c.Error("E-USER-1", "name", "reserved", "is a system account's name")
		}
		if len(c.Get("allowed-address").Items()) == 0 {
			c.Error("E-USER-2", "allowed-address", "required", "must name at least one prefix, so a login can't come from anywhere by default")
		}
		for _, p := range c.Get("allowed-address").Items() {
			if pr, err := netip.ParsePrefix(p.Str()); err == nil && pr.Bits() == 0 {
				c.Warn("W-USER-1", "allowed-address", "everywhere", p.Str()+" lets this account log in from anywhere")
			}
		}
		if g := c.Get("group").Str(); g != "" {
			if _, ok := auth.Resolve(c.Config, g); !ok {
				c.Error("E-USER-5", "group", "unknown-group", "is neither a built-in group (full, read) nor a group of /system/user/group: add the group first, or move its members before removing it")
			}
		}
	},
}

// UserSettings is the password policy and lockout.
var UserSettings = schema.Object{
	Path: UserSettingsPath, Title: "User settings", Kind: schema.Singleton,
	Help: "Password policy and failed-login lockout, for every channel but the console.",
	Fields: []schema.Field{
		{Name: "minimum-password-length", Type: schema.Int(8, 128), Default: 12, Impact: live, Group: "Passwords",
			Help: "Checked when a password is set."},
		{Name: "minimum-categories", Type: schema.Int(0, 4), Default: 0, Impact: live, Group: "Passwords",
			Help: "How many of digits, lowercase, uppercase and symbols a new password needs."},
		{Name: "reject-username-in-password", Type: schema.Bool, Default: true, Impact: live, Group: "Passwords",
			Help: "Refuse a new password that contains the user's name."},
		{Name: "lockout-threshold", Type: schema.Int(0, 100), Default: 5, Impact: live, Group: "Lockout",
			Help: "Failures from one source, within lockout-window, that lock that user out from it. 0 is off."},
		{Name: "lockout-window", Type: schema.Duration(time.Minute, 24*time.Hour), Default: "15m", Impact: live, Group: "Lockout",
			Help: "How long a failure counts for."},
		{Name: "lockout-duration", Type: schema.Duration(time.Minute, 24*time.Hour), Default: "15m", Impact: live, Group: "Lockout",
			Help: "How long a lockout lasts. Within one boot it is measured by the boot clock, so a step of the system clock (the first NTP sync of a box whose clock was wrong) neither ends it early nor lengthens it; after a reboot it is judged by the system clock."},
		{Name: "lockout-ipv6-prefix", Type: schema.Int(48, 128), Default: 64, Impact: live, Group: "Lockout",
			Help: "An IPv6 source counts as its prefix of this length, so a host with a /64 can't try from a fresh address each time."},
	},
	Status: []schema.StatusField{
		{Name: "locked-users", Type: schema.List(schema.String(256), 0), Help: "User, source and until when."},
	},
	Actions: []schema.Action{{Name: "clear-lockouts", Impact: schema.ImpactDestroys, Scope: schema.ScopeObject, Help: "Clears every lockout: user logins and the sources locked out of the API by refused tokens."}},
	Validate: func(c *schema.RowCheck) {
		if c.Get("lockout-threshold").Int() == 0 {
			c.Warn("W-USER-3", "lockout-threshold", "off", "with no lockout, passwords can be guessed for as long as anyone likes")
		}
	},
}

// SSHKeyType is a single-line OpenSSH public key with no options. It's stored as type and
// base64 only, so the same key with another comment is the same key.
var SSHKeyType = sample(schema.Canonical(16384, func(s string) (string, error) {
	k, err := login.ParsePublicKey(s)
	if err != nil {
		return "", err
	}
	return k.Line(), nil
}), SampleKey)

// SampleKey is a public key for examples and tests. Its private half was thrown away.
const SampleKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHEA3bwEl9oOQz+bI/W3p7I+ERfwXwCWSvIy7Ed60/YI"

// SampleRootKey is another, for root's keys, as a key can't be both a user's and root's.
// Its private half was thrown away too. ssh-keygen -l: SHA256:itQKuwfva4ejEDHzxvw5Dr3ey3jWj5juzk6aI/Xu948.
const SampleRootKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJzI63tSwp29aj6gtccUTznXsOkNq08sroku8MOL5CRe"

// RootKeyType is SSHKeyType, with its own example.
var RootKeyType = sample(SSHKeyType, SampleRootKey)

func sample(t schema.StringType, s string) schema.StringType {
	t.Sample = s
	return t
}

// KeyExpiry is a date or a time in UTC, or unlimited.
var KeyExpiry = schema.Or(sample(schema.Canonical(32, func(s string) (string, error) {
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return t.Format("2006-01-02"), nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC().Format("2006-01-02T15:04:05Z"), nil
	}
	return "", errors.New("must be a date such as 2027-01-31, a time such as 2027-01-31T12:00:00Z, or unlimited")
}), "2030-01-31"), "unlimited")

// ExpiryTime reads a stored expiry: a date means the start of the next day, UTC.
func ExpiryTime(s string) (time.Time, bool) {
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return t.Add(24 * time.Hour), true
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, true
	}
	return time.Time{}, false
}

// SSHKey is one public key for SSH login.
var SSHKey = schema.Object{
	Path: SSHKeyPath, Title: "SSH keys", Kind: schema.Collection, Key: "key",
	Help: "Public keys for SSH login. Changes apply at the next login. From a web session, adding, changing or removing a key of your own user needs your current password, given with the commit; an SSH or console session needs none.",
	Fields: []schema.Field{
		{Name: "user", Type: schema.Ref(UserPath), Required: true, Impact: live, Group: general,
			Help: "Whose key this is."},
		{Name: "key", Type: SSHKeyType, Required: true, Immutable: true, Impact: live, Group: general,
			Help: "One OpenSSH public key: type, base64, and a comment, which isn't kept here. DSA is refused."},
		{Name: "allowed-from", Type: sourcePrefixes, Impact: live, Group: general,
			Help: "Where this key may log in from, within the user's allowed-address. Empty means the user's."},
		{Name: "expires", Type: KeyExpiry, Default: "unlimited", Impact: live, Group: general,
			Help: "After this, the key is left out and sshd's expiry-time refuses it as well."},
		{Name: "verify-required", Type: schema.Bool, Default: false, Impact: live, Group: "Security key",
			Help: "A security key must verify the user too, as by a PIN."},
		{Name: "touch-required", Type: schema.Bool, Default: true, Impact: live, Group: "Security key",
			Help: "A security key must be touched."},
		{Name: "disabled", Type: schema.Bool, Default: false, Impact: live, Group: general,
			Help: "Keep the key, but don't let it log in."},
	},
	Status: []schema.StatusField{
		{Name: "key-type", Type: schema.String(64), Help: "The key's type, saying when it's a security key."},
		{Name: "bits", Type: schema.Gauge("bits"), Help: "The key's size."},
		{Name: "fingerprint", Type: schema.String(64), Help: "SHA-256, as ssh-keygen -l prints it."},
		{Name: "last-used", Type: schema.Time, Help: "The last login with it, from sshd's ExposeAuthInfo. Left out until it has been used."},
	},
	Actions: []schema.Action{
		{Name: "import", Scope: schema.ScopeObject, Help: "Stages one row per line of an authorized_keys file, refusing them all if any line fails.", Args: []schema.Field{
			{Name: "user", Type: userName, Required: true, Help: "Whose keys these are."},
			{Name: "keys", Type: schema.List(schema.String(16384), 1000), Required: true, Help: "The lines, one key each."},
			{Name: "candidate", Type: schema.String(64), Required: true, Help: "The candidate to stage them in."},
		}},
	},
	Validate: func(c *schema.RowCheck) {
		k, err := login.ParsePublicKey(c.Get("key").Str())
		if err != nil {
			return // the type has already refused it
		}
		if k.Type == "ssh-rsa" {
			min := int(singletonRow(c.Config, SSHServicePath).Get("required-rsa-size").Int())
			if min == 0 {
				min = int(Default(&SSHService, "required-rsa-size").Int())
			}
			if k.Bits < min {
				c.Error("E-KEY-1", "key", "rsa-size", fmt.Sprintf("is %d bits, below /system/service/ssh required-rsa-size of %d", k.Bits, min))
			}
		}
		if !k.Security && (c.Get("verify-required").Bool() || !c.Get("touch-required").Bool()) {
			c.Error("E-KEY-2", "verify-required", "security-key", "only applies to a security key, and this isn't one")
		}
		user, ok := c.Config.Row(UserPath, c.Get("user").Str())
		if !ok {
			return
		}
		for _, p := range c.Get("allowed-from").Items() {
			if !prefixWithin(p.Str(), user.Get("allowed-address").Items()) {
				c.Error("E-KEY-3", "allowed-from", "within-user", p.Str()+" is outside the user's allowed-address")
			}
		}
	},
}

// RootKey is one of root's public keys, for SSH login while /system/service/ssh
// root-login=key (A-300, A-410). It's an ssh-key with no user: root has no allowed-address, so
// each key says where it logs in from.
var RootKey = schema.Object{
	Path: RootKeyPath, Title: "Root's SSH keys", Kind: schema.Collection, Key: "key",
	Help: "Public keys root logs in over SSH with, only while /system/service/ssh root-login=key, and never by password. Changes apply at the next login.",
	Fields: []schema.Field{
		{Name: "key", Type: RootKeyType, Required: true, Immutable: true, Impact: live, Group: general,
			Help: "One OpenSSH public key: type, base64, and a comment, which isn't kept here. DSA is refused."},
		{Name: "allowed-from", Type: sourcePrefixes, Required: true, Impact: live, Group: general,
			Help: "Where this key may log in from. Required, as root has no allowed-address. A bare address is a /32 or /128."},
		{Name: "expires", Type: KeyExpiry, Default: "unlimited", Impact: live, Group: general,
			Help: "After this, the key is left out and sshd's expiry-time refuses it as well."},
		{Name: "verify-required", Type: schema.Bool, Default: false, Impact: live, Group: "Security key",
			Help: "A security key must verify the user too, as by a PIN."},
		{Name: "touch-required", Type: schema.Bool, Default: true, Impact: live, Group: "Security key",
			Help: "A security key must be touched."},
		{Name: "disabled", Type: schema.Bool, Default: false, Impact: live, Group: general,
			Help: "Keep the key, but don't let it log in."},
	},
	Status: []schema.StatusField{
		{Name: "key-type", Type: schema.String(64), Help: "The key's type, saying when it's a security key."},
		{Name: "bits", Type: schema.Gauge("bits"), Help: "The key's size."},
		{Name: "fingerprint", Type: schema.String(64), Help: "SHA-256, as ssh-keygen -l prints it."},
		{Name: "last-used", Type: schema.Time, Help: "The last root login with it, as the login helper recorded it. Left out until it has been used."},
	},
	Validate: func(c *schema.RowCheck) {
		k, err := login.ParsePublicKey(c.Get("key").Str())
		if err != nil {
			return // the type has already refused it
		}
		if k.Type == "ssh-rsa" {
			min := int(singletonRow(c.Config, SSHServicePath).Get("required-rsa-size").Int())
			if min == 0 {
				min = int(Default(&SSHService, "required-rsa-size").Int())
			}
			if k.Bits < min {
				c.Error("E-KEY-1", "key", "rsa-size", fmt.Sprintf("is %d bits, below /system/service/ssh required-rsa-size of %d", k.Bits, min))
			}
		}
		if !k.Security && (c.Get("verify-required").Bool() || !c.Get("touch-required").Bool()) {
			c.Error("E-KEY-2", "verify-required", "security-key", "only applies to a security key, and this isn't one")
		}
		if len(c.Get("allowed-from").Items()) == 0 {
			c.Error("E-KEY-5", "allowed-from", "required", "must name at least one prefix, as root has no allowed-address to fall back on")
		}
		for _, p := range c.Get("allowed-from").Items() {
			if pr, err := netip.ParsePrefix(p.Str()); err == nil && pr.Bits() == 0 {
				c.Warn("W-KEY-1", "allowed-from", "everywhere", p.Str()+" lets root log in with this key from anywhere the service allows")
			}
		}
		// One key, one account: sshd would let it in as either, and last-used couldn't say which.
		for _, uk := range c.Config.Rows(SSHKeyPath) {
			if uk.Get("key").Str() == c.Get("key").Str() {
				c.Error("E-KEY-4", "key", "one-account", "is also a key of user "+userNameOf(c.Config, uk.Get("user").Str())+": a key logs in as one account only")
			}
		}
	},
}

// userNameOf is a user's name from its row's id, or the id if there's no such row.
func userNameOf(cfg *schema.Config, id string) string {
	if u, ok := cfg.Row(UserPath, id); ok {
		return u.Get("name").Str()
	}
	return id
}

// prefixWithin reports whether a prefix lies inside one of a list of prefixes.
func prefixWithin(s string, list []schema.Value) bool {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return false
	}
	for _, it := range list {
		q, err := netip.ParsePrefix(it.Str())
		if err == nil && q.Bits() <= p.Bits() && q.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// Session is the live session table: a view of the core's own, not stored.
var Session = schema.Object{
	Path: SessionPath, Title: "Sessions", Kind: schema.Collection, View: true,
	Help: "Who's logged in, on every channel. kill ends a session.",
	Status: []schema.StatusField{
		{Name: "id", Type: schema.String(64), Help: "The session's id."},
		{Name: "user", Type: schema.String(64), Help: "The user logged in."},
		{Name: "group", Type: schema.String(64), Help: "The user's group."},
		{Name: "via", Type: schema.String(16), Help: "console, ssh, shell, terminal, cli, web or api."},
		{Name: "address", Type: schema.IP, Help: "Where from. For a web session, the address of its last request, which may differ from the one it logged in from. An IPv4-mapped address shows as IPv4. Left out for a session that did not come from an address, such as the console."},
		{Name: "login-address", Type: schema.IP, Help: "Where the session logged in from, which does not change. Left out when it did not come from an address."},
		{Name: "key", Type: schema.String(64), Help: "The fingerprint of the key that logged in, if one did."},
		{Name: "started", Type: schema.Time, Help: "When the session started."},
		{Name: "last-active", Type: schema.Time, Help: "The last input."},
		{Name: "parent", Type: schema.String(64), Help: "For a shell, the CLI session that started it. For a terminal, the web session it belongs to."},
		{Name: "safe-mode", Type: schema.Bool, Help: "Whether this session holds safe mode."},
		{Name: "commit-mode", Type: schema.Enum("staged", "auto"), Help: "staged, or auto when the session commits each change that validates at once."},
	},
	Actions: []schema.Action{{Name: "kill", Impact: schema.ImpactDisrupts, Scope: schema.ScopeRow, Help: "Ends the session and any shell it started. Audited."}},
}

// SourcePrefixes is the type of allowed-address, for other packages' checks.
var SourcePrefixes = sourcePrefixes

// currentPassword is the argument of the actions a person runs on their own row that change how they
// log in: the password they have now, so a stolen cookie or an unattended session can't change it.
var currentCode = schema.Field{SecretText: true, Name: "current-code", Type: schema.String(16),
	Help: "A current code from your authenticator app, for your own row when it has no password and a second factor is enrolled. A wrong one counts as a failed login from here. Never logged or shown."}

var currentPassword = schema.Field{SecretText: true, Name: "current-password", Type: schema.String(256),
	Help: "Your current password. A wrong one counts as a failed login from here. Never logged or shown."}
