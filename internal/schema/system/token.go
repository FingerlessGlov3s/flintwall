package system

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/auth"
	"flintwall.org/flintwall/internal/schema"
)

// TokenPath is /system/user/api-token.
const TokenPath = "/system/user/api-token"

// An API token is fwt_<id>_<secret>: id is 16 base32 characters, public, to find a token from a log
// line; secret is 43 base64url characters, 256 bits from crypto/rand. Only the SHA-256 of the secret is
// stored: a slow hash buys nothing on 256 random bits (A-1492).
const TokenPrefix = "fwt_"

var tokenIDEnc = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewTokenID makes a token's public id.
func NewTokenID() (string, error) {
	b := make([]byte, 10)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return tokenIDEnc.EncodeToString(b), nil
}

// NewTokenSecret makes a token's secret.
func newTokenSecret() ([]byte, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return []byte(base64.RawURLEncoding.EncodeToString(b)), nil
}

// NewTokenSecret is newTokenSecret for the engine's rotate.
func NewTokenSecret() ([]byte, error) { return newTokenSecret() }

// TokenString is the whole token a client sends.
func TokenString(id string, secret []byte) string { return TokenPrefix + id + "_" + string(secret) }

// ParseToken splits fwt_<id>_<secret>. It checks the shape only.
func ParseToken(s string) (id, secret string, ok bool) {
	rest, found := strings.CutPrefix(s, TokenPrefix)
	if !found {
		return "", "", false
	}
	id, secret, found = strings.Cut(rest, "_")
	if !found || len(id) != 16 || len(secret) != 43 {
		return "", "", false
	}
	if _, err := tokenIDEnc.DecodeString(id); err != nil {
		return "", "", false
	}
	if _, err := base64.RawURLEncoding.DecodeString(secret); err != nil {
		return "", "", false
	}
	return id, secret, true
}

// TokenHash is what is stored for a secret.
func TokenHash(secret []byte) ([]byte, error) {
	sum := sha256.Sum256(secret)
	return []byte(hex.EncodeToString(sum[:])), nil
}

// TokenVerify compares a secret with a stored hash in constant time, over the whole of both.
func TokenVerify(stored, secret []byte) bool {
	want, _ := TokenHash(secret)
	return subtle.ConstantTimeCompare(stored, want) == 1
}

// carriedTokenHash checks a token's hash read back from an export made with show-secrets: exactly 64
// lowercase hex digits, the sha256 TokenHash stores. The message never quotes the value (A-5712).
func carriedTokenHash(stored []byte) error {
	if len(stored) != 64 {
		return errors.New("must be a token's stored hash as /export show-secrets writes it: exactly 64 lowercase hex digits")
	}
	for _, c := range stored {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return errors.New("must be a token's stored hash as /export show-secrets writes it: exactly 64 lowercase hex digits")
		}
	}
	return nil
}

var tokenSecret = schema.SecretType{Hash: TokenHash, Verify: TokenVerify, Generate: newTokenSecret, AutoOnAdd: true, Reveal: true,
	CarryHash: carriedTokenHash,
	RevealAs: func(row schema.Row, plain []byte) string { return TokenString(row.Get("token-id").Str(), plain) }}

// allowedFrom is a source prefix, with a zone for a link-local one: 192.0.2.0/24, 2001:db8::/32, or
// fe80::/64%lan0.
var allowedFrom = func() schema.StringType {
	t := schema.Canonical(80, func(s string) (string, error) {
		pfx, zone, _ := strings.Cut(strings.TrimSpace(s), "%")
		p, err := netip.ParsePrefix(pfx)
		if err != nil {
			a, err2 := netip.ParseAddr(pfx)
			if err2 != nil {
				return "", errors.New("must be an address or prefix such as 192.0.2.0/24 or 2001:db8::/32")
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		p = unmap(p).Masked()
		out := p.String()
		if p.Addr().IsLinkLocalUnicast() && p.Addr().Is6() {
			if zone == "" {
				return "", errors.New("a link-local prefix needs its interface, such as fe80::/64%lan0")
			}
			out += "%" + zone
		} else if zone != "" {
			return "", errors.New("only a link-local prefix has a zone")
		}
		return out, nil
	})
	t.Sample = "2001:db8::/32"
	return t
}()

func unmap(p netip.Prefix) netip.Prefix {
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p
}

// ZoneResolver turns an IPv6 zone, an interface name (lan0) or an interface index (2), into the
// interface's index on this host. It reports false for a zone that names no interface here.
type ZoneResolver func(zone string) (index int, ok bool)

// HostZone resolves a zone against this host's interfaces: a name first, then an index that exists.
func HostZone(zone string) (int, bool) {
	if ifi, err := net.InterfaceByName(zone); err == nil {
		return ifi.Index, true
	}
	if n, err := strconv.Atoi(zone); err == nil && n > 0 {
		if ifi, err := net.InterfaceByIndex(n); err == nil {
			return ifi.Index, true
		}
	}
	return 0, false
}

// SameZone reports whether two zones denote the same interface (A-5650). The kernel and the web process
// zone a link-local source by interface index (fe80::1%2) or by name (fe80::1%lan0) depending on what
// the address was read through, while an allowed-from entry is written with the name, so the two are
// compared by interface index. A zone that names no interface here is never the same as anything (fail
// closed), identical text included.
func SameZone(a, b string, resolve ZoneResolver) bool {
	if a == "" || b == "" {
		return false
	}
	if resolve == nil {
		return false
	}
	ia, ok := resolve(a)
	if !ok {
		return false
	}
	ib, ok := resolve(b)
	return ok && ia == ib
}

// SourceMatches reports whether a source is in one of a token's allowed-from entries, with this host's
// interfaces resolving the zones.
func SourceMatches(src netip.Addr, entries []string) bool {
	return SourceMatchesWith(src, entries, HostZone)
}

// SourceMatchesWith is SourceMatches with the interface lookup given, so a test needs no real interface.
// An IPv4-mapped source counts as the IPv4 address. An entry with a zone matches only a link-local source
// whose zone is the same interface (by name or by index, A-5650); an entry with no zone matches whatever
// zone the source has.
func SourceMatchesWith(src netip.Addr, entries []string, resolve ZoneResolver) bool {
	src = src.Unmap()
	for _, e := range entries {
		pfx, zone, _ := strings.Cut(e, "%")
		p, err := netip.ParsePrefix(pfx)
		if err != nil {
			continue
		}
		if zone != "" && !(src.Is6() && src.IsLinkLocalUnicast() && SameZone(src.Zone(), zone, resolve)) {
			continue
		}
		if p.Contains(src.WithZone("")) {
			return true
		}
	}
	return false
}

// tokenExpiry is unlimited, a date, or a duration that the engine turns into a date when the token is
// made: a duration counts from creation, so editing another field later does not move it.
var tokenExpiry = func() schema.StringType {
	t := schema.Canonical(40, func(s string) (string, error) {
		s = strings.TrimSpace(s)
		if s == "unlimited" {
			return s, nil
		}
		if d, err := schema.ParseDuration(s); err == nil {
			if d < time.Hour {
				return "", errors.New("must be at least 1h")
			}
			return schema.FormatDuration(d), nil
		}
		for _, layout := range []string{time.RFC3339, "2006-01-02"} {
			if tm, err := time.Parse(layout, s); err == nil {
				return tm.UTC().Format(time.RFC3339), nil
			}
		}
		return "", errors.New("must be unlimited, a duration such as 90d, or a date such as 2027-01-31")
	})
	t.Sample = "90d"
	return t
}()

// Token is /system/user/api-token (A-1492).
var Token = schema.Object{
	Path: TokenPath, Title: "API tokens", Kind: schema.Collection, Key: "name",
	Help: "Tokens for REST API access, scoped by path, with an expiry and the addresses they may be used from. A token is sent as Authorization: Bearer fwt_<id>_<secret>. Adding a row makes the secret and shows the token once, on the reply: it is stored only as a hash and can't be read back. Its rights are the intersection of its scope and permissions with its user's group, never more.",
	Fields: []schema.Field{
		{Name: "name", Type: schema.Matching(40, `^[a-z][a-z0-9_.-]*$`, "must be 1 to 40 lowercase letters, digits, _, . and -, starting with a letter"),
			Required: true, Impact: live, Group: general, Help: "The token's name, shown in the audit log beside the user."},
		{Name: "user", Type: schema.Ref(UserPath), Required: true, Immutable: true, Impact: live, Group: general,
			Help: "The Flintwall user the token acts as. The user's group must allow the api channel."},
		{Name: "scope", Type: schema.Set(groupRule, 64), Required: true, Impact: live, Group: "Rights",
			Help: "<path-prefix>:<verbs>, as in a group. No default, so an unscoped token cannot exist. It can't go beyond the user's group (never narrowed silently)."},
		{Name: "permissions", Type: schema.Set(schema.Enum(auth.AllPerms...), len(auth.AllPerms)), Impact: live, Group: "Rights",
			Help: "Permissions the token holds beyond read and write, a subset of its group's. Empty by default. user-admin lets the token change users, groups, SSH keys and other users' tokens through the API (its own changes are audited as the token, and it can still give no more than its group holds). shell and dns-raw are never allowed on a token."},
		{Name: "expires", Type: tokenExpiry, Default: "90d", Impact: live, Group: general,
			Help: "A date, a duration from when the token was made (kept as a date), or unlimited, which draws a warning."},
		{Name: "rate-limit", Type: schema.Or(schema.Int(1, 100000).In("count/min"), "none"), Impact: live, Group: "Rights",
			Help: "Requests this token may make a minute, REST and MCP together. Unset follows the api service's token-request-rate; none puts no limit on this token. The burst is the service's token-request-burst."},
		{Name: "allowed-from", Type: schema.Set(allowedFrom, 64), Required: true, Impact: live, Group: "Rights",
			Help: "The source prefixes the token may be used from, within the user's allowed-address. A link-local prefix needs its interface: fe80::/64%lan0."},
		{Name: "token-id", Type: schema.Matching(16, `^[A-Z2-7]{16}$`, "set by the box").WithSample("ABCDEFGHIJKLMNOP"), Immutable: true, Computed: true, Impact: live, Group: general,
			Help: "The token's public part, fwt_<id>, to find it from a log line. Set by the box when the token is made."},
		{Name: "created", Type: schema.String(40), Immutable: true, Computed: true, Impact: live, Group: general, Help: "When the token was made. Set by the box."},
		{Name: "secret", Type: tokenSecret, Impact: live, Group: general, Help: "The token's secret, as a hash. Write-only."},
		{Name: "comment", Type: schema.String(256), Impact: live, Group: general, Help: "A note for whoever reads this next."},
		{Name: "disabled", Type: schema.Bool, Default: false, Impact: live, Group: general, Help: "The token is refused while this is set."},
	},
	Status: []schema.StatusField{
		{Name: "token", Type: schema.Bool, Help: "Whether a secret is set. The token itself is shown once when it is made."},
		{Name: "state", Type: schema.Enum("active", "disabled", "expired", "revoked", "user-disabled", "channel-refused", "no-secret"), Help: "Whether the token works now, and if not, why."},
		{Name: "id", Type: schema.String(24), Help: "fwt_<id>: the public part, to find the token from a log line."},
		{Name: "expires-after", Type: schema.Timespan("s").OrUnlimited(), Help: "Time left, or never."},
		{Name: "last-used", Type: schema.Time, Help: "When it last worked. Left out until it has worked."},
		{Name: "last-used-from", Type: schema.String(64), Help: "Where from."},
		{Name: "refused-uses", Type: schema.Counter("count"), Help: "Uses refused for this token: the right id with the wrong secret, or from outside allowed-from."},
		{Name: "last-refused-from", Type: schema.String(64), Help: "The source of the last refused use."},
		{Name: "rate-limited-requests", Type: schema.Counter("count"), Help: "Requests refused because the token was over the api service's token-request-rate, since the core started. They are not refused uses and count toward no lockout."},
		{Name: "last-rate-limited-at", Type: schema.Time, Help: "When the last of them was. Left out until there has been one."},
	},
	Actions: []schema.Action{
		{Name: "rotate", Needs: "write", NoToken: true, Also: []schema.Need{{Perm: "read"}}, Impact: schema.ImpactDisrupts, Scope: schema.ScopeRow, Help: "Makes a new secret and shows the token once. The old secret stops working at once, with no commit, and a rollback can't bring it back. From a web session, give your current password: a token is a login that outlives the session.", Args: []schema.Field{tokenCurrentPassword}},
		{Name: "revoke", Needs: "write", Also: []schema.Need{{Perm: "read"}}, Impact: schema.ImpactDestroys, Scope: schema.ScopeRow, Help: "Retires the secret at once, with no commit. The row stays, with state revoked, until it is removed; a rollback can't undo it."},
	},
	Validate: func(c *schema.RowCheck) {
		if c.Get("secret").IsZero() && !c.Get("token-id").IsZero() {
			// As after a plain text export's restore, which carries no secret (A-5731, A-5712).
			c.Error("E-TOKEN-8", "secret", "unset", "the token has no secret, as after a restore from a plain export: restore from /export show-secrets or a backup with secrets to keep its original secret, or set secret=auto on it for a new one, shown once, or remove it")
		}
		var user schema.Row
		found := false
		if id := c.Get("user").Str(); id != "" && c.Config != nil {
			user, found = c.Config.Row(UserPath, id)
		}
		if !found {
			c.Error("E-TOKEN-1", "user", "user", "must be a Flintwall user of this box")
			return
		}
		g, ok := auth.Resolve(c.Config, user.Get("group").Str())
		if !ok || !g.CanLogIn("api") {
			c.Error("E-TOKEN-6", "user", "no-api-channel", "the user's group doesn't allow the api channel, so a token for them could never be used")
			return
		}
		for _, it := range c.Get("scope").Items() {
			r, ok := auth.ParseRule(it.Str())
			if ok && !g.Covers(r) {
				c.Error("E-TOKEN-2", "scope", "beyond-group", "the rule "+r.String()+" goes beyond the user's group, and a token is never narrowed silently: remove it or give the group more")
			}
		}
		for _, it := range c.Get("permissions").Items() {
			p := it.Str()
			if p == auth.PermShell || p == auth.PermDNSRaw {
				c.Error("E-TOKEN-5", "permissions", p, p+" is never allowed on a token: a leaked token must not be root on the box")
			} else if !g.Perms[p] {
				c.Error("E-TOKEN-4", "permissions", "beyond-group", "the "+p+" permission is not one the user's group holds")
			} else if p == auth.PermBackupSecrets {
				c.Warn("W-TOKEN-2", "permissions", "backup-secrets", "this token may take secrets off the box under a passphrase")
			}
		}
		allowed := user.Get("allowed-address").Items()
		for _, it := range c.Get("allowed-from").Items() {
			pfx, _, _ := strings.Cut(it.Str(), "%")
			p, err := netip.ParsePrefix(pfx)
			if err != nil {
				continue
			}
			inside := false
			for _, a := range allowed {
				ap, err := netip.ParsePrefix(strings.TrimSpace(a.Str()))
				if err != nil {
					if ad, err2 := netip.ParseAddr(a.Str()); err2 == nil {
						ap = netip.PrefixFrom(ad, ad.BitLen())
					} else {
						continue
					}
				}
				ap = unmap(ap)
				if ap.Contains(p.Addr()) && ap.Bits() <= p.Bits() {
					inside = true
				}
			}
			if !inside {
				c.Error("E-TOKEN-3", "allowed-from", "outside-user", it.Str()+" is outside the user's allowed-address: a token can't be used from where its user can't log in")
			}
		}
		if c.Get("expires").Str() == "unlimited" {
			c.Warn("W-TOKEN-1", "expires", "unlimited", "the token never expires: a leaked one works for ever")
		}
	},
}

// tokenCurrentPassword is what a web session gives to rotate a token (A-3934).
var tokenCurrentPassword = schema.Field{SecretText: true, Name: "current-password", Type: schema.String(256),
	Help: "Your current password, from a web session. A wrong one counts as a failed login from here. Never logged or shown."}
