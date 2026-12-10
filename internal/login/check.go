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
	"sort"
	"strings"
	"sync"
	"time"
)

// State is what the helpers record between logins: failures and lockouts by user and
// source, and each user's last good login. It's beside the cache, and the core reads it for
// status and clears it for unlock.
type State struct {
	Failures  map[string][]time.Time `json:"failures"`
	Locked    map[string]time.Time   `json:"locked"`
	// FailuresBoot and LockedBoot say when each failure happened, and when each lockout ends, by the boot clock
	// and the boot id (A-3610): within one boot the boot clock decides, which a step of the wall clock (the
	// first sync of a clock that was wrong) neither ends nor lengthens; after a reboot the wall times above
	// decide. FailuresBoot[k][i] belongs to Failures[k][i]; one with no id, as every entry an older release
	// wrote, is judged by the wall clock. Both are left out when there is no boot clock to read.
	FailuresBoot map[string][]BootTime `json:"failures-boot,omitempty"`
	LockedBoot   map[string]BootTime   `json:"locked-boot,omitempty"`
	LastLogin map[string]LastLogin   `json:"last-login"`
	// KeyUsed is each key's last login, by fingerprint, recorded by the core from what sshd
	// told the CLI (A-143).
	KeyUsed map[string]time.Time `json:"key-used,omitempty"`
	// SSHKeys is the key each recent SSH connection logged in with, by its process and start time,
	// from sshd's own log line (A-413). It is kept for an hour, for the audit of a root login.
	SSHKeys map[string]SSHKey `json:"ssh-keys,omitempty"`
	// LoginsDropped counts refused attempts not recorded as the logins file was full, until the
	// core audits the count (A-805).
	LoginsDropped int `json:"logins-dropped,omitempty"`
}

// LastLogin is one user's last good login.
type LastLogin struct {
	Time    time.Time `json:"time"`
	From    string    `json:"from,omitempty"`
	Channel string    `json:"channel"`
	// Failed counts failures since the one before this.
	Failed int `json:"failed-before,omitempty"`
	// Previous is the login before this one, which the login summary shows.
	Previous *LastLogin `json:"previous,omitempty"`
}

func lockKey(user, source string) string { return user + " " + source }

// Previous is a login kept as the one before the next, without its own previous, so the
// state doesn't grow a chain.
func Previous(l LastLogin) *LastLogin {
	if l.Time.IsZero() {
		return nil
	}
	l.Previous = nil
	return &l
}

func previous(l LastLogin) *LastLogin { return Previous(l) }

// SplitLockKey reads a lockout key back as user and source.
func SplitLockKey(k string) (user, source string) {
	user, source, _ = strings.Cut(k, " ")
	return user, source
}

// ReadState reads the counters. A missing file is no failures.
func ReadState(dir string) (State, error) {
	s := State{}
	data, err := os.ReadFile(filepath.Join(dir, StateFile))
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return s, err
	default:
		if err := json.Unmarshal(data, &s); err != nil {
			return State{}, fmt.Errorf("login state: %w", err)
		}
	}
	if s.Failures == nil {
		s.Failures = map[string][]time.Time{}
	}
	if s.Locked == nil {
		s.Locked = map[string]time.Time{}
	}
	if s.LastLogin == nil {
		s.LastLogin = map[string]LastLogin{}
	}
	if s.FailuresBoot == nil {
		s.FailuresBoot = map[string][]BootTime{}
	}
	if s.LockedBoot == nil {
		s.LockedBoot = map[string]BootTime{}
	}
	return s, nil
}

// UpdateState changes the counters under the lock, so two logins at once can't lose one's count.
func UpdateState(dir string, f func(*State) error) error {
	unlock, err := lockDir(filepath.Join(dir, LockFile))
	if err != nil {
		return err
	}
	defer unlock()
	s, err := ReadState(dir)
	if err != nil {
		return err
	}
	if err := f(&s); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", " ")
	if err != nil {
		return err
	}
	// Readable by the helpers' group, as the cache's readable half is: the keys helper runs as
	// AuthorizedKeysCommandUser, not root, and reads lockouts from here. One it couldn't read
	// would fail closed and refuse every key, root's included (A-417).
	if gid := fileGroup(filepath.Join(dir, UsersFile)); gid > 0 {
		return writeAtomic(filepath.Join(dir, StateFile), append(data, '\n'), 0o640, gid)
	}
	return writeAtomic(filepath.Join(dir, StateFile), append(data, '\n'), 0o600, -1)
}

// prune drops failures older than the window and lockouts that have run out.
func (s *State) prune(now time.Time, window time.Duration) {
	cur, haveBoot := BootNow()
	for k, ts := range s.Failures {
		keep := make([]time.Time, 0, len(ts))
		keepBoot := make([]BootTime, 0, len(ts))
		for i, t := range ts {
			if failureAge(t, s.failureBoot(k, i), now, cur, haveBoot) <= window {
				keep = append(keep, t)
				keepBoot = append(keepBoot, s.failureBoot(k, i))
			}
		}
		if len(keep) == 0 {
			s.dropFailures(k)
		} else {
			s.Failures[k], s.FailuresBoot[k] = keep, keepBoot
		}
	}
	for k := range s.Locked {
		if _, locked := s.LockedUntil2(k, now); !locked {
			s.dropLock(k)
		}
	}
}

// failureBoot is the boot stamp of a failure, empty for one an older release wrote.
func (s *State) failureBoot(k string, i int) BootTime {
	if b := s.FailuresBoot[k]; i < len(b) {
		return b[i]
	}
	return BootTime{}
}

// failureAge is how long ago a failure was: by the boot clock when it was in this boot, else by the wall clock.
func failureAge(t time.Time, at BootTime, now time.Time, cur BootTime, haveBoot bool) time.Duration {
	if haveBoot && at.ID != "" && at.ID == cur.ID {
		return time.Duration((cur.Clock - at.Clock) * float64(time.Second))
	}
	return now.Sub(t)
}

// addFailure counts a failure under k, with the boot clock beside the time.
func (s *State) addFailure(k string, now time.Time) {
	if s.Failures == nil {
		s.Failures = map[string][]time.Time{}
	}
	if s.FailuresBoot == nil {
		s.FailuresBoot = map[string][]BootTime{}
	}
	for len(s.FailuresBoot[k]) < len(s.Failures[k]) { // entries an older release wrote
		s.FailuresBoot[k] = append(s.FailuresBoot[k], BootTime{})
	}
	cur, _ := BootNow()
	s.Failures[k] = append(s.Failures[k], now)
	s.FailuresBoot[k] = append(s.FailuresBoot[k], cur)
}

// dropFailures forgets the failures under k.
func (s *State) dropFailures(k string) {
	delete(s.Failures, k)
	delete(s.FailuresBoot, k)
}

// lock locks k out for d from now, by the wall clock and by the boot clock.
func (s *State) lock(k string, now time.Time, d time.Duration) {
	if s.Locked == nil {
		s.Locked = map[string]time.Time{}
	}
	if s.LockedBoot == nil {
		s.LockedBoot = map[string]BootTime{}
	}
	s.Locked[k] = now.Add(d)
	if cur, ok := BootNow(); ok {
		s.LockedBoot[k] = BootTime{ID: cur.ID, Clock: cur.Clock + d.Seconds()}
	} else {
		delete(s.LockedBoot, k)
	}
}

// dropLock ends the lockout k.
func (s *State) dropLock(k string) {
	delete(s.Locked, k)
	delete(s.LockedBoot, k)
}

// ClearAll forgets every lockout and failure.
func (s *State) ClearAll() {
	s.Locked, s.Failures = map[string]time.Time{}, map[string][]time.Time{}
	s.LockedBoot, s.FailuresBoot = map[string]BootTime{}, map[string][]BootTime{}
}

// recent counts the failures under key k that fell inside the counting window. prune keeps them
// for longer, for the failed-before count a good login shows, so the threshold test must not
// count what prune kept (A-1030).
func (s *State) recent(k string, now time.Time, window time.Duration) int {
	cur, haveBoot := BootNow()
	n := 0
	for i, t := range s.Failures[k] {
		if failureAge(t, s.failureBoot(k, i), now, cur, haveBoot) <= window {
			n++
		}
	}
	return n
}

// LockedUntil reports whether user is locked out from a source key, and until when.
func (s *State) LockedUntil(user, source string, now time.Time) (time.Time, bool) {
	return s.LockedUntil2(lockKey(user, source), now)
}

// LockedUntil2 is LockedUntil for a lockout key. Within the boot the lockout began in, the boot clock decides
// whether it still holds, and the time it gives is now plus what is left of it; after a reboot, or with no
// boot clock, it is the wall time stored (A-3610).
func (s *State) LockedUntil2(k string, now time.Time) (time.Time, bool) {
	until, ok := s.Locked[k]
	if !ok {
		return until, false
	}
	if at, has := s.LockedBoot[k]; has && at.ID != "" {
		if cur, haveBoot := BootNow(); haveBoot && cur.ID == at.ID {
			left := time.Duration((at.Clock - cur.Clock) * float64(time.Second))
			return now.Add(left), left > 0
		}
	}
	return until, now.Before(until)
}

// Unlock clears a user's lockouts and failures, from every source.
func (s *State) Unlock(user string) {
	for k := range s.Locked {
		if u, _ := SplitLockKey(k); u == user {
			s.dropLock(k)
		}
	}
	for k := range s.Failures {
		if u, _ := SplitLockKey(k); u == user {
			s.dropFailures(k)
		}
	}
}

// UnknownUser is the name a failure is kept under when the name tried is no user's: one key for each source,
// not one for each name, so a client that tries many names, or one very long name, cannot grow the state.
const UnknownUser = "-"

// maxFailureKeys bounds the failure table. Past it the keys with the oldest last failure go, so the state
// file stays small however many sources there are.
const maxFailureKeys = 5000

// ValidName says a name is shaped like a user's: the schema's pattern and length. A name that is not is
// no user's, whatever else is true, and is never written to the audit log or the state as it was sent.
func ValidName(n string) bool {
	if len(n) == 0 || len(n) > 32 || n[0] < 'a' || n[0] > 'z' {
		return false
	}
	for i := 0; i < len(n); i++ {
		c := n[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-') {
			return false
		}
	}
	return true
}

// capFailures drops the failure keys with the oldest last failure while there are more than maxFailureKeys.
func (s *State) capFailures() {
	if len(s.Failures) <= maxFailureKeys {
		return
	}
	type kt struct {
		k string
		t time.Time
	}
	all := make([]kt, 0, len(s.Failures))
	for k, ts := range s.Failures {
		all = append(all, kt{k, ts[len(ts)-1]})
	}
	slices.SortFunc(all, func(a, b kt) int { return a.t.Compare(b.t) })
	for _, e := range all[:len(all)-maxFailureKeys] {
		s.dropFailures(e.k)
	}
}

// Request is one login attempt.
type Request struct {
	User     string
	Password []byte
	Source   string // empty on the console
	Channel  string
	Now      time.Time
}

// Refusal says why a login was refused. The helper logs it, and the person trying is only
// ever told the login failed, so a wrong name and a wrong password look the same.
type Refusal struct{ Reason string }

func (r *Refusal) Error() string { return "login refused: " + r.Reason }

// dummy is a real hash, checked when the user doesn't exist, so the time taken doesn't say
// whether a name is real. It is made on the first use and not when the package loads: flint, flint-auth
// and the core all load this package, and the helpers sshd runs for a key a client merely offers would
// each pay a hash of 64 MiB before any login.
var dummy = sync.OnceValue(func() []byte {
	h, _ := HashPassword([]byte("flintwall-no-such-user"))
	return h
})

// verifyPassword is VerifyPassword, called through a variable so a test can stand in for the hash and
// see where in a login it runs (statelock_unix_test.go). Nothing else sets it.
var verifyPassword = VerifyPassword

// CheckPassword checks a password login against the cache, and records the outcome. Lockouts
// never apply on the console, so a lockout can't strand the box.
func (c *Cache) CheckPassword(req Request) error {
	if c.Secrets == nil {
		return errors.New("the login cache's hashes aren't readable")
	}
	if req.User == RootUser {
		// Never by password, whatever sshd's own PermitRootLogin says, and not counted: with no
		// password to guess, counting would only let anyone lock root's key out (A-412).
		return &Refusal{Reason: "root never logs in by password"}
	}
	u, ok := c.User(req.User)
	// A name that is no user's is counted under one key, not under what was sent.
	lname := req.User
	if !ok {
		lname = UnknownUser
	}
	hash := dummy()
	if ok {
		if h := c.Secrets.Hashes[u.Name]; h != "" {
			hash = []byte(h)
		}
	}
	console := req.Channel == ChannelConsole
	var src netip.Addr
	var key string
	if !console {
		var err error
		if src, err = ParseSource(req.Source); err != nil {
			verifyPassword(hash, req.Password)
			return &Refusal{Reason: "no usable source address"}
		}
		key = SourceKey(src, c.Users.Settings.IPv6Prefix)
	}
	lock := c.Users.Settings
	// The hash is checked once, before the state lock is taken: argon2id takes 64 MiB and most of a
	// second on a small box, and held inside the lock it made every other state write on the box
	// (a login on another channel, a recorded login, an unlock) wait behind each login (A-1031). It is checked for a locked-out source and an unknown user too, so the time taken says
	// neither. The lock is then taken only to apply the counters, and the lockout is decided under it.
	good := verifyPassword(hash, req.Password)
	var refusal *Refusal
	if !console && lock.Threshold > 0 {
		// A source already locked out is refused without touching the state: no lock to wait for, and
		// nothing to write. It is looked at again under the lock for one that locks meanwhile.
		if st, err := ReadState(c.Dir); err == nil {
			if until, locked := st.LockedUntil(lname, key, req.Now); locked {
				return &Refusal{Reason: "locked out from " + key + " until " + until.UTC().Format(time.RFC3339)}
			}
		}
	}
	err := UpdateState(c.Dir, func(s *State) error {
		s.prune(req.Now, max(lock.Window, lock.Duration))
		s.capFailures()
		if !console && lock.Threshold > 0 {
			if until, locked := s.LockedUntil(lname, key, req.Now); locked {
				refusal = &Refusal{Reason: "locked out from " + key + " until " + until.UTC().Format(time.RFC3339)}
				return nil
			}
		}
		switch {
		case !ok:
			refusal = &Refusal{Reason: "no such user"}
		case c.Secrets.Hashes[u.Name] == "":
			refusal = &Refusal{Reason: "no password set"}
		case !u.CanUse(req.Channel):
			refusal = &Refusal{Reason: "disabled, or its group can't log in on " + req.Channel}
		case !console && !InPrefixes(src, u.Allowed):
			refusal = &Refusal{Reason: "source " + src.String() + " isn't in allowed-address"}
		case !good:
			refusal = &Refusal{Reason: "wrong password"}
		}
		if refusal != nil {
			if !console && lock.Threshold > 0 {
				k := lockKey(lname, key)
				s.addFailure(k, req.Now)
				if s.recent(k, req.Now, lock.Window) >= lock.Threshold {
					s.lock(k, req.Now, lock.Duration)
					s.dropFailures(k)
				}
			}
			return nil
		}
		failed := 0
		for k, ts := range s.Failures {
			if user, _ := SplitLockKey(k); user == u.Name {
				failed += len(ts)
			}
		}
		if !console {
			s.dropFailures(lockKey(req.User, key))
		}
		from := ""
		if !console {
			from = src.String()
		}
		s.LastLogin[u.Name] = LastLogin{Time: req.Now.UTC(), From: from, Channel: req.Channel, Failed: failed, Previous: previous(s.LastLogin[u.Name])}
		return nil
	})
	if err != nil {
		return err
	}
	if refusal != nil {
		return refusal
	}
	return nil
}

// KeyLines returns the authorized_keys lines for a user logging in over SSH from source,
// or none: an unknown, disabled or locked user, or one whose group can't use SSH, gets none.
// Each key has restrict,pty and from=, and its expiry is both left out here and written as
// expiry-time, so a stale cache still can't let an expired key in (A-143). pty, as restrict
// alone refuses a terminal, and a user's shell is the CLI, which needs one interactively (A-466).
func (c *Cache) KeyLines(user, source string, now time.Time) []string {
	if user == RootUser {
		return c.rootKeyLines(source, now)
	}
	u, ok := c.User(user)
	if !ok || !u.CanUse(ChannelSSH) || c.lockedFrom(user, source, now) {
		return nil
	}
	var out []string
	for _, k := range u.Keys {
		from := k.AllowedFrom
		if len(from) == 0 {
			from = u.Allowed
		}
		if l, ok := keyLine(k, from, now, "pty"); ok {
			out = append(out, l)
		}
	}
	return out
}

// rootKeyLines are root's keys, only while root-login=key, each from its own allowed-from,
// which root's keys must have, as root has no allowed-address. They take a terminal, as root
// logs in to its own shell and not the CLI (A-411).
func (c *Cache) rootKeyLines(source string, now time.Time) []string {
	if !c.RootOn() || c.lockedFrom(RootUser, source, now) {
		return nil
	}
	var out []string
	for _, k := range c.Users.Root.Keys {
		if l, ok := keyLine(k, k.AllowedFrom, now, "pty"); ok {
			out = append(out, l)
		}
	}
	return out
}

// keyLine is one authorized_keys line: restrict, from=, the key's own options, and any extra
// ones restrict would otherwise take away. A disabled or expired key, or one with nowhere to
// log in from, has none.
func keyLine(k Key, from []string, now time.Time, extra ...string) (string, bool) {
	if k.Disabled || (!k.Expires.IsZero() && !now.Before(k.Expires)) {
		return "", false
	}
	pats := sshPatterns(from)
	if len(pats) == 0 {
		return "", false
	}
	opts := append([]string{"restrict"}, extra...)
	opts = append(opts, `from="`+strings.Join(pats, ",")+`"`)
	if !k.Expires.IsZero() {
		opts = append(opts, `expiry-time="`+k.Expires.UTC().Format("20060102150405")+`Z"`)
	}
	if k.VerifyRequired {
		opts = append(opts, "verify-required")
	}
	if k.NoTouch {
		opts = append(opts, "no-touch-required")
	}
	return strings.Join(opts, ",") + " " + k.Key, true
}

// PrincipalLines returns the authorized_principals lines for a user: each principal with
// restrict, pty and the user's allowed addresses (A-130, A-466). Root has none: it logs in by its own keys
// only (A-410).
func (c *Cache) PrincipalLines(user, source string, now time.Time) []string {
	if user == RootUser {
		return nil
	}
	u, ok := c.User(user)
	if !ok || !u.CanUse(ChannelSSH) || len(u.Allowed) == 0 || c.lockedFrom(user, source, now) {
		return nil
	}
	opts := `restrict,pty,from="` + strings.Join(sshPatterns(u.Allowed), ",") + `"`
	var out []string
	for _, p := range u.Principals {
		out = append(out, opts+" "+p)
	}
	return out
}

// LockedFrom reports whether user is locked out from source, for PAM's account stage, which sshd
// runs after a key or certificate is accepted as well as after a password: a second check of the
// lockout the keys helper applies, from the source sshd gives PAM, the same one the password's
// failures were counted against.
func (c *Cache) LockedFrom(user, source string, now time.Time) bool {
	return c.lockedFrom(user, source, now)
}

// lockedFrom applies a password lockout to keys and certificates too: a locked user is
// locked, whichever way they try. Without a source, nothing can be checked, so nothing is
// refused for it: sshd always gives one.
func (c *Cache) lockedFrom(user, source string, now time.Time) bool {
	if c.Users.Settings.Threshold == 0 || source == "" {
		return false
	}
	a, err := ParseSource(source)
	if err != nil {
		return true
	}
	s, err := ReadState(c.Dir)
	if err != nil {
		return true // fail closed: a state file that can't be read is no proof of no lockout
	}
	_, locked := s.LockedUntil(user, SourceKey(a, c.Users.Settings.IPv6Prefix), now)
	return locked
}

// sshPatterns writes prefixes as OpenSSH's from= takes them: CIDR in either family, with an
// IPv4-mapped prefix as the IPv4 one, since sshd reports a mapped client by its IPv4 address.
func sshPatterns(prefixes []string) []string {
	var out []string
	for _, s := range prefixes {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			continue
		}
		out = append(out, unmapPrefix(p).String())
	}
	sort.Strings(out)
	return slices.Compact(out)
}

// SecondFactorLocked reports whether a user is locked out from a source, as the password check
// would find: a code isn't even checked then. The console is never locked out.
func (c *Cache) SecondFactorLocked(user, source, channel string, now time.Time) bool {
	if channel == ChannelConsole || c.Users.Settings.Threshold == 0 {
		return false
	}
	return c.lockedFrom(user, source, now)
}

// RecordSecondFactorFailure counts a wrong verification code as a failed login, toward the same
// lockout as a wrong password, by user and source, an IPv6 source by its prefix (A-502). The
// console's aren't counted, as its lockouts never apply. It reports whether the user is now
// locked out from the source.
func (c *Cache) RecordSecondFactorFailure(user, source, channel string, now time.Time) (bool, error) {
	lock := c.Users.Settings
	if channel == ChannelConsole || lock.Threshold == 0 {
		return false, nil
	}
	src, err := ParseSource(source)
	if err != nil {
		return true, err
	}
	k := lockKey(user, SourceKey(src, lock.IPv6Prefix))
	// The failures are kept apart from the password's: the password was right to get this far, and
	// its success clears its own failures, which would give every new login a clean count to
	// guess codes with. The lockout they cause is the same one.
	fk := lockKey(user, "second-factor:"+SourceKey(src, lock.IPv6Prefix))
	locked := false
	err = UpdateState(c.Dir, func(s *State) error {
		s.prune(now, max(lock.Window, lock.Duration))
		s.addFailure(fk, now)
		if s.recent(fk, now, lock.Window) >= lock.Threshold {
			s.lock(k, now, lock.Duration)
			s.dropFailures(fk)
			locked = true
		}
		return nil
	})
	return locked, err
}

// ClearSecondFactorFailures forgets a user's wrong codes from a source, after a right one.
func (c *Cache) ClearSecondFactorFailures(user, source, channel string) error {
	lock := c.Users.Settings
	if channel == ChannelConsole || lock.Threshold == 0 {
		return nil
	}
	src, err := ParseSource(source)
	if err != nil {
		return err
	}
	fk := lockKey(user, "second-factor:"+SourceKey(src, lock.IPv6Prefix))
	return UpdateState(c.Dir, func(s *State) error {
		s.dropFailures(fk)
		return nil
	})
}

// ErrNoPassword is CheckCurrentPassword's answer for a user with no password: there is nothing to give.
var ErrNoPassword = errors.New("the user has no password")

// CheckCurrentPassword is the check made when a person already logged in changes their own password
// or second factor and must give the current password again (A-2260). It is the password check of a
// login without a login's side effects: no last-login record, and the channel and allowed-address are
// not asked again, since the session is already in. A wrong password counts toward the same lockout,
// under the same key, as a failed login from that source, so guessing here is no cheaper than at the
// login. A source that does not parse (the local socket has none) is counted under one key of its own.
// The console is never locked out, as at a login. A user with no password gets ErrNoPassword.
func (c *Cache) CheckCurrentPassword(user string, password []byte, source, channel string, now time.Time) error {
	if c.Secrets == nil {
		return errors.New("the login cache's hashes aren't readable")
	}
	u, ok := c.User(user)
	if !ok || user == RootUser {
		verifyPassword(dummy(), password)
		return &Refusal{Reason: "no such user"}
	}
	h := c.Secrets.Hashes[u.Name]
	if h == "" {
		return ErrNoPassword
	}
	console := channel == ChannelConsole
	lock := c.Users.Settings
	key := "local"
	if !console {
		if src, err := ParseSource(source); err == nil {
			key = SourceKey(src, lock.IPv6Prefix)
		}
	}
	counted := !console && lock.Threshold > 0
	// A source that is locked out is refused before the hash is made: the hash is most of the cost, and a
	// locked-out source would otherwise cost one for every try. The lockout is read again with the
	// result, under the state's lock.
	if counted {
		if s, err := ReadState(c.Dir); err == nil {
			if until, locked := s.LockedUntil(u.Name, key, now); locked {
				return &Refusal{Reason: "locked out from " + key + " until " + until.UTC().Format(time.RFC3339)}
			}
		}
	}
	good := verifyPassword([]byte(h), password)
	var refusal *Refusal
	err := UpdateState(c.Dir, func(s *State) error {
		s.prune(now, max(lock.Window, lock.Duration))
		s.capFailures()
		if counted {
			if until, locked := s.LockedUntil(u.Name, key, now); locked {
				refusal = &Refusal{Reason: "locked out from " + key + " until " + until.UTC().Format(time.RFC3339)}
				return nil
			}
		}
		if good {
			if counted {
				s.dropFailures(lockKey(u.Name, key))
			}
			return nil
		}
		refusal = &Refusal{Reason: "wrong password"}
		if counted {
			k := lockKey(u.Name, key)
			s.addFailure(k, now)
			if s.recent(k, now, lock.Window) >= lock.Threshold {
				s.lock(k, now, lock.Duration)
				s.dropFailures(k)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if refusal != nil {
		return refusal
	}
	return nil
}
