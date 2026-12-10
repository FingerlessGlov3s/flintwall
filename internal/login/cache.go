package login

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// File names in the cache directory.
const (
	UsersFile   = "users.json"   // names, groups, keys: readable by the helpers' group
	SecretsFile = "secrets.json" // argon2id hashes: root only
	StateFile   = "state.json"   // lockout counters and last logins, written by the helpers
	LockFile    = "state.lock"
	// RootLoginsFile is root's SSH logins, appended by the PAM helper as each happens and
	// moved into the audit log by the core (A-300, A-413). Root only.
	RootLoginsFile = "root-logins.jsonl"
)

// Version is the cache format. A helper refuses a cache it doesn't understand, rather than
// guess, which fails closed: nobody logs in by password or key, and the console's rescue is
// the boot menu.
const Version = 1

// Channels a group can log in on.
const (
	ChannelConsole = "console"
	ChannelSSH     = "ssh"
	ChannelWeb     = "web"
	ChannelAPI     = "api"
)

// Users is the readable half of the cache.
type Users struct {
	Version  int     `json:"version"`
	Revision int     `json:"revision"`
	Users    []User  `json:"users"`
	Settings Lockout `json:"lockout"`
	// Banner is /system/note login-banner, which the console's login program shows before it asks.
	Banner string `json:"login-banner,omitempty"`
	// Root is root's SSH login, present only while /system/service/ssh root-login=key (A-300,
	// A-411). A cache without it lets root in by nothing, so an older cache fails closed.
	Root    *Root     `json:"root,omitempty"`
	Written time.Time `json:"written"`
}

// RootUser is the one account that logs in with no /system/user row: over SSH, by key only,
// and only while root-login=key (A-300).
const RootUser = "root"

// Root is root's SSH login as login sees it: its keys, from /system/user/root-key.
type Root struct {
	Keys []Key `json:"keys"`
}

// RootOn reports whether root may log in over SSH at all, as the cache has it.
func (c *Cache) RootOn() bool { return c.Users.Root != nil }

// User is one account as login sees it.
type User struct {
	Name       string   `json:"name"`
	UID        uint32   `json:"uid"`
	Group      string   `json:"group"`
	Disabled   bool     `json:"disabled,omitempty"`
	Allowed    []string `json:"allowed-address"`
	Principals []string `json:"principals,omitempty"`
	Shell      bool     `json:"shell,omitempty"`
	// ReadLog says the group's path rules let it read /log, so the CLI's rescue set may show the
	// log with the core down, as no more than the core would (A-522). An older cache has none,
	// which refuses.
	ReadLog  bool     `json:"read-log,omitempty"`
	Channels []string `json:"login-channels"`
	HasPass  bool     `json:"has-password,omitempty"`
	// SecondFactor says the account has TOTP, or must enrol it, so its password logins need a
	// code from the core: never the TOTP secret, which stays in the core (A-311, A-502).
	SecondFactor bool  `json:"second-factor,omitempty"`
	Keys         []Key `json:"keys,omitempty"`
}

// Key is one public key.
type Key struct {
	Key            string    `json:"key"` // type and base64, no comment
	Fingerprint    string    `json:"fingerprint"`
	AllowedFrom    []string  `json:"allowed-from,omitempty"`
	Expires        time.Time `json:"expires,omitzero"`
	VerifyRequired bool      `json:"verify-required,omitempty"`
	NoTouch        bool      `json:"no-touch-required,omitempty"`
	Disabled       bool      `json:"disabled,omitempty"`
}

// Lockout is /system/user/settings as the helpers need it.
type Lockout struct {
	Threshold  int           `json:"threshold"`
	Window     time.Duration `json:"window"`
	Duration   time.Duration `json:"duration"`
	IPv6Prefix int           `json:"ipv6-prefix"`
}

// Secrets is the root-only half: a hash per user with a password.
type Secrets struct {
	Version  int               `json:"version"`
	Revision int               `json:"revision"`
	Hashes   map[string]string `json:"hashes"`
}

// Cache is both halves, as read by a helper.
type Cache struct {
	Dir     string
	Users   Users
	Secrets *Secrets // nil when not readable, as for the keys helper
}

// Open reads the cache. withSecrets also reads the hashes, which needs root.
func Open(dir string, withSecrets bool) (*Cache, error) {
	c := &Cache{Dir: dir}
	if err := readJSON(filepath.Join(dir, UsersFile), &c.Users); err != nil {
		return nil, err
	}
	if c.Users.Version != Version {
		return nil, fmt.Errorf("login cache version %d, this helper reads %d", c.Users.Version, Version)
	}
	if withSecrets {
		var s Secrets
		if err := readJSON(filepath.Join(dir, SecretsFile), &s); err != nil {
			return nil, err
		}
		if s.Version != Version {
			return nil, fmt.Errorf("login cache version %d, this helper reads %d", s.Version, Version)
		}
		c.Secrets = &s
	}
	return c, nil
}

func readJSON(path string, v any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	// Fields this version doesn't know are ignored, not refused: the cache is on the state dataset,
	// so after a rollback an older version reads what a newer core wrote, and logins mustn't stop
	// until the older core writes its own (A-610). Damage still fails, as invalid JSON.
	return json.Unmarshal(data, v)
}

// User finds an account by name.
func (c *Cache) User(name string) (*User, bool) {
	for i := range c.Users.Users {
		if c.Users.Users[i].Name == name {
			return &c.Users.Users[i], true
		}
	}
	return nil, false
}

// CanUse reports whether the account may log in on a channel at all.
func (u *User) CanUse(channel string) bool {
	return !u.Disabled && slices.Contains(u.Channels, channel)
}

// Write writes both halves, each atomically, the hashes readable only by root and the rest
// by the helpers' group. gid is that group, or -1 to leave it as root's.
func Write(dir string, users Users, secrets Secrets, gid int) error {
	if err := os.MkdirAll(dir, 0o711); err != nil {
		return err
	}
	users.Version, secrets.Version = Version, Version
	data, err := json.MarshalIndent(users, "", " ")
	if err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(dir, UsersFile), append(data, '\n'), 0o640, gid); err != nil {
		return err
	}
	if secrets.Hashes == nil {
		secrets.Hashes = map[string]string{}
	}
	data, err = json.MarshalIndent(secrets, "", " ")
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(dir, SecretsFile), append(data, '\n'), 0o600, -1)
}

// writeAtomic writes through a temporary file, fsynced and renamed, so a reader sees the old
// file or the new one, never part of one.
func writeAtomic(path string, data []byte, mode fs.FileMode, gid int) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			os.Remove(name)
		}
	}()
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if gid >= 0 {
		if err := chownGroup(tmp, gid); err != nil {
			tmp.Close()
			return err
		}
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	ok = true
	return syncDir(filepath.Dir(path))
}

// WriteFile is writeAtomic for other files the core keeps beside the cache, such as account
// files and sshd's.
func WriteFile(path string, data []byte, mode fs.FileMode) error {
	return writeAtomic(path, data, mode, -1)
}

// ParseSource reads a session's source address. An IPv4-mapped address is its IPv4 address,
// as the session table and every check treat ::ffff:192.0.2.10 as 192.0.2.10. A zone is kept
// off: a link-local source is matched by its address.
func ParseSource(s string) (netip.Addr, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return netip.Addr{}, errors.New("no source address")
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, err
	}
	return a.WithZone("").Unmap(), nil
}

// SourceString is a source address as the audit log and a session record it, one form for every kind of
// entry: an IPv4-mapped address as its IPv4 address, and a link-local IPv6 address with its zone as the
// kernel gave it (fe80::1%2, the interface index form, or the name the caller was given). Any other address
// has no zone, so IPv4 and global IPv6 read as they always did.
func SourceString(a netip.Addr) string {
	a = a.Unmap()
	if !(a.Is6() && a.IsLinkLocalUnicast()) {
		a = a.WithZone("")
	}
	return a.String()
}

// SourceText is SourceString for an address given as text; text that is not an address is returned as it is.
func SourceText(s string) string {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return s
	}
	return SourceString(a)
}

// InPrefixes reports whether an address is in one of a list of prefixes. A prefix in IPv4-mapped
// form counts as the IPv4 prefix it maps, so either spelling works on either side.
func InPrefixes(a netip.Addr, prefixes []string) bool {
	a = a.WithZone("").Unmap()
	for _, s := range prefixes {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			if b, err2 := netip.ParseAddr(s); err2 == nil {
				p = netip.PrefixFrom(b, b.BitLen())
			} else {
				continue
			}
		}
		p = unmapPrefix(p)
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func unmapPrefix(p netip.Prefix) netip.Prefix {
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked()
	}
	return p
}

// SourceKey is how a source is counted for lockout: an IPv4 address alone, and an IPv6
// address by its prefix of the configured length, /64 by default (A-142).
func SourceKey(a netip.Addr, v6bits int) string {
	a = a.WithZone("").Unmap()
	if a.Is4() {
		return a.String()
	}
	if v6bits <= 0 || v6bits > 128 {
		v6bits = 64
	}
	p, _ := a.Prefix(v6bits)
	return p.String()
}
