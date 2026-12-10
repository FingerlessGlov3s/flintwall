// Package accounts applies /system/user and its keys and settings: the login cache the
// helpers read (A-125), and the account files /etc/passwd, /etc/group and /etc/shadow link to
// (A-144). It also reports users' and keys' status, and carries out unlock and
// clear-lockouts.
package accounts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/auth"
	"flintwall.org/flintwall/internal/login"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/store"
)

// Options says where things go.
type Options struct {
	// CacheDir is the login cache, on the state dataset.
	CacheDir string
	// AccountsDir gets passwd, group and shadow. Empty leaves account files alone, as in
	// tests and on a development machine.
	AccountsDir string
	// BaseDir holds the system's own passwd, group and shadow, which come first.
	BaseDir string
	// HomeDir holds each user's home, for their CLI history. Empty makes none.
	HomeDir string
	// Chown gives a home to its user. Nil is os.Chown. It is a field so a test of something else that makes
	// a user can stand in for it where the test runs without the right to chown; the daemon leaves it nil.
	Chown func(path string, uid, gid int) error
	// Shell is the CLI, each account's login shell (A-132).
	Shell string
	// UsersGID is the group every user is in, which the API socket belongs to.
	UsersGID int
	// HelperGID is the group that may read the cache's readable half, -1 for root's.
	HelperGID int
	Secrets   *store.Secrets
	// SecondFactor says whether a user is enrolled in TOTP, which the core keeps outside config, for
	// the cache's second-factor flag (A-502). Nil is nobody.
	SecondFactor func(user string) bool
	Now          func() time.Time
}

// Subsystem is the accounts subsystem.
type Subsystem struct {
	o Options
	// noted is what the SSH log watcher does with a line; a test replaces it.
	noted func(login.Accepted, time.Time)
}

// New returns the subsystem.
func New(o Options) *Subsystem {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Shell == "" {
		o.Shell = "/usr/bin/flint"
	}
	if o.UsersGID == 0 {
		o.UsersGID = 2000
	}
	s := &Subsystem{o: o}
	s.noted = func(a login.Accepted, t time.Time) { login.NoteAccepted(s.o.CacheDir, a, t) }
	return s
}

// State is the cache and the account files, with secret references in place of hashes.
type State struct {
	Users    login.Users
	Refs     map[string]string // user to their password's secret reference
	Accounts map[string]string // file name to content, when AccountsDir is set
	NoGroup  []string          // users whose group is neither built in nor a row, which can do nothing
}

func (s State) key() string {
	u := s.Users
	u.Written, u.Version = time.Time{}, 0
	data, _ := json.Marshal(struct {
		U login.Users
		R map[string]string
	}{u, s.Refs})
	return string(data)
}

// Name implements recon.Subsystem.
func (s *Subsystem) Name() string { return "accounts" }

// DependsOn implements recon.Subsystem.
func (s *Subsystem) DependsOn() []string { return nil }

// Desired implements recon.Subsystem. Pure: the base account files are read when the
// subsystem plans, not here.
func (s *Subsystem) Desired(e *schema.Effective) (recon.State, error) {
	st := State{Refs: map[string]string{}}
	set := e.Rows(system.UserSettingsPath)[0]
	st.Users.Settings = login.Lockout{
		Threshold:  int(set.Get("lockout-threshold").Int()),
		Window:     duration(set.Get("lockout-window")),
		Duration:   duration(set.Get("lockout-duration")),
		IPv6Prefix: int(set.Get("lockout-ipv6-prefix").Int()),
	}
	if note := e.Rows(system.NotePath); len(note) > 0 {
		st.Users.Banner = note[0].Get("login-banner").Str()
	}
	names := map[string]string{}
	for _, r := range e.Rows(system.UserPath) {
		names[r.ID] = r.Get("name").Str()
		g, found := auth.Resolve(e.Config, r.Get("group").Str())
		if !found {
			st.NoGroup = append(st.NoGroup, r.Get("name").Str())
		}
		uid, _ := e.ID(schema.PoolUID, r.ID)
		u := login.User{
			Name: r.Get("name").Str(), UID: uid, Group: g.Name, Disabled: r.Get("disabled").Bool(),
			Allowed: strs(r.Get("allowed-address")), Principals: strs(r.Get("principals")),
			Shell: g.Perms[auth.PermShell], Channels: slices.Clone(g.Channels),
			ReadLog: g.Check(system.LogPath, auth.Read).Allowed,
		}
		u.SecondFactor = r.Get("totp-required").Bool() || g.TOTPRequired || (s.o.SecondFactor != nil && s.o.SecondFactor(u.Name))
		if len(u.Principals) == 0 {
			u.Principals = []string{u.Name}
		}
		if ref := r.Get("password").Str(); ref != "" {
			u.HasPass = true
			st.Refs[u.Name] = ref
		}
		st.Users.Users = append(st.Users.Users, u)
	}
	byName := map[string]*login.User{}
	for i := range st.Users.Users {
		byName[st.Users.Users[i].Name] = &st.Users.Users[i]
	}
	for _, k := range e.Rows(system.SSHKeyPath) {
		u := byName[names[k.Get("user").Str()]]
		if u == nil {
			continue
		}
		key, err := cacheKey(k)
		if err != nil {
			return nil, fmt.Errorf("ssh-key %s: %w", k.ID, err)
		}
		u.Keys = append(u.Keys, key)
	}
	sort.Slice(st.Users.Users, func(i, j int) bool { return st.Users.Users[i].Name < st.Users.Users[j].Name })
	for i := range st.Users.Users {
		sort.Slice(st.Users.Users[i].Keys, func(a, b int) bool { return st.Users.Users[i].Keys[a].Key < st.Users.Users[i].Keys[b].Key })
	}
	// Root's login is in the cache only while root-login=key, so with it off the helpers have
	// nothing to let root in by, whatever sshd's config says (A-300, A-411).
	if ssh := e.Rows(system.SSHServicePath); len(ssh) > 0 && ssh[0].Get("root-login").Str() == "key" {
		root := &login.Root{Keys: []login.Key{}}
		for _, k := range e.Rows(system.RootKeyPath) {
			key, err := cacheKey(k)
			if err != nil {
				return nil, fmt.Errorf("root-key %s: %w", k.ID, err)
			}
			root.Keys = append(root.Keys, key)
		}
		sort.Slice(root.Keys, func(a, b int) bool { return root.Keys[a].Key < root.Keys[b].Key })
		st.Users.Root = root
	}
	return st, nil
}

// cacheKey is a key row, a user's or root's, as the cache has it.
func cacheKey(k schema.EffRow) (login.Key, error) {
	pk, err := login.ParsePublicKey(k.Get("key").Str())
	if err != nil {
		return login.Key{}, err
	}
	key := login.Key{Key: pk.Line(), Fingerprint: pk.Fingerprint(), AllowedFrom: strs(k.Get("allowed-from")),
		VerifyRequired: k.Get("verify-required").Bool(), NoTouch: !k.Get("touch-required").Bool(), Disabled: k.Get("disabled").Bool()}
	if t, ok := system.ExpiryTime(k.Get("expires").Str()); ok {
		key.Expires = t.UTC()
	}
	return key, nil
}

// RootLoginAlarm is the alarm that stands while root can log in over SSH (A-300, A-414).
const RootLoginAlarm = "root-login"

// Alerts implements recon.Alerter: while root-login=key, a standing warning says root can log
// in, and it clears when it's off.
func (s *Subsystem) Alerts(_ context.Context, desired recon.State) []recon.Alert {
	d, ok := desired.(State)
	if !ok {
		return nil
	}
	var out []recon.Alert
	if names := s.withoutAccount(d.Users); len(names) > 0 {
		out = append(out, recon.Alert{Kind: UserWithoutAccountAlarm, Detail: "these users have no account of their own, as their name or uid is already one of the system's, so they can't log in: " + strings.Join(names, ", ") + ". Rename them"})
	}
	if len(d.NoGroup) > 0 {
		out = append(out, recon.Alert{Kind: UserWithoutGroupAlarm, Detail: "these users are in a group that does not exist, so they have no access and cannot log in: " + strings.Join(d.NoGroup, ", ") + ". Add the group again, or move them to another"})
	}
	if d.Users.Root == nil {
		return out
	}
	n := 0
	for _, k := range d.Users.Root.Keys {
		if !k.Disabled {
			n++
		}
	}
	return append(out, recon.Alert{Kind: RootLoginAlarm, Severity: "warning", Detail: fmt.Sprintf("root can log in over SSH by key, as /system/service/ssh root-login=key, with %d enabled keys in /system/user/root-key. Each root login is audited. Set root-login=no once it isn't needed", n)})
}

// UserWithoutGroupAlarm stands while a user's group does not resolve, as after a rollback past the
// group's removal (A-1491).
const UserWithoutGroupAlarm = "user-without-group"

// UserWithoutAccountAlarm stands while a user's name or uid is the image's own.
const UserWithoutAccountAlarm = "user-without-account"

// withoutAccount is the users accountFiles leaves out because a system account has their name.
func (s *Subsystem) withoutAccount(u login.Users) []string {
	taken := map[string]bool{}
	for _, l := range s.base("passwd") {
		name, _, _ := strings.Cut(l, ":")
		taken[name] = true
	}
	var out []string
	for _, user := range u.Users {
		if taken[user.Name] || user.UID == 0 {
			out = append(out, user.Name)
		}
	}
	return out
}

// TakeAudit implements recon.AuditSource: root's SSH logins, and every other login and refused
// attempt on SSH and the console, as the login helpers recorded each, and the rescue shells that ran
// with rescue.log unwritable (A-1001), for the audit log (A-413,
// A-805). If either can't be taken, neither is, and both are taken again next time.
func (s *Subsystem) TakeAudit() ([]recon.AuditRecord, func() error, error) {
	roots, rootDone, err := login.TakeRootLogins(s.o.CacheDir)
	if err != nil {
		return nil, nil, err
	}
	logins, loginsDone, err := login.TakeLogins(s.o.CacheDir)
	if err != nil {
		return nil, nil, err
	}
	rescues, rescueDone, err := login.TakeRescueShells(s.o.CacheDir)
	if err != nil {
		return nil, nil, err
	}
	out := make([]recon.AuditRecord, 0, len(roots)+len(logins))
	for _, l := range roots {
		r := recon.AuditRecord{Time: l.Time, Event: "login.root", User: login.RootUser, Via: "ssh", Source: l.From, Result: "success"}
		switch {
		case l.Bad != "":
			r.Time, r.Result, r.Detail = s.o.Now().UTC(), "failed", "a root login record that doesn't parse: "+l.Bad
		case l.Key != "":
			r.Detail = "by key " + l.Key
		default:
			r.Detail = "by key, which sshd didn't name"
		}
		out = append(out, r)
	}
	for _, l := range logins {
		out = append(out, s.loginRecord(l))
	}
	for _, r := range rescues {
		out = append(out, rescueRecord(r, s.o.Now().UTC()))
	}
	return out, func() error { return errors.Join(rootDone(), loginsDone(), rescueDone()) }, nil
}

// loginRecord is a login helper's record as an audit entry: login, by whom, on which channel,
// from where, how, and the result, with the reason for a refusal.
func (s *Subsystem) loginRecord(l login.LoginRecord) recon.AuditRecord {
	switch {
	case l.Bad != "":
		return recon.AuditRecord{Time: s.o.Now().UTC(), Event: "login", User: "system", Via: "system", Result: "failed",
			Detail: "a login record that doesn't parse: " + l.Bad}
	case l.Dropped > 0:
		return recon.AuditRecord{Time: s.o.Now().UTC(), Event: "login", User: "system", Via: "system", Result: "failed",
			Detail: fmt.Sprintf("%d refused logins weren't recorded one by one, as the record was full", l.Dropped)}
	}
	user := l.User
	if user == "" {
		user = "(unknown)"
	}
	// A refusal whose method was not known when it was refused (a held login, a name the cache lacks) has
	// none: say no "by" then, not "by : reason" (AUDIT-METHOD-1).
	detail := ""
	if l.Method != "" {
		detail = "by " + l.Method
	}
	if l.Key != "" {
		detail = strings.TrimSpace(detail + " " + l.Key)
	}
	if l.Reason != "" {
		if detail != "" {
			detail += ": "
		}
		detail += l.Reason
	}
	return recon.AuditRecord{Time: l.Time, Event: "login", User: user, Via: l.Channel, Source: l.From, Result: l.Result, Detail: detail}
}

func duration(v schema.Value) time.Duration {
	d, _ := schema.ParseDuration(v.Str())
	return d
}

func strs(v schema.Value) []string {
	var out []string
	for _, it := range v.Items() {
		out = append(out, it.Str())
	}
	return out
}

// Actual implements recon.Subsystem: what the cache and the account files hold now.
func (s *Subsystem) Actual(context.Context) (recon.State, error) {
	st := State{Refs: map[string]string{}}
	c, err := login.Open(s.o.CacheDir, false)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return st, nil
	case err != nil:
		// A cache that can't be read is rewritten, which is the repair.
		return State{Refs: map[string]string{"": "unreadable"}}, nil
	}
	st.Users = c.Users
	st.Users.Revision = 0
	var refs struct {
		Refs map[string]string `json:"refs"`
	}
	if data, err := os.ReadFile(filepath.Join(s.o.CacheDir, refsFile)); err == nil {
		json.Unmarshal(data, &refs)
	}
	if refs.Refs != nil {
		st.Refs = refs.Refs
	}
	if s.o.AccountsDir != "" {
		st.Accounts = map[string]string{}
		for _, f := range []string{"passwd", "group", "shadow"} {
			data, err := os.ReadFile(filepath.Join(s.o.AccountsDir, f))
			if err == nil {
				st.Accounts[f] = string(data)
			}
		}
	}
	return st, nil
}

// refsFile records which secret each hash came from, so a plan can tell a changed
// password without reading any hash.
const refsFile = "refs.json"

// Plan implements recon.Subsystem.
func (s *Subsystem) Plan(desired, actual recon.State) []recon.Op {
	d := desired.(State)
	if s.o.AccountsDir != "" {
		d.Accounts = s.accountFiles(d.Users)
	}
	var ops []recon.Op
	if actual == nil || d.key() != actual.(State).key() {
		ops = append(ops, recon.Op{Kind: "update", Object: "login cache", Detail: fmt.Sprintf("%d users", len(d.Users.Users)), Impact: schema.Live, Data: d})
	}
	if s.o.AccountsDir != "" && (actual == nil || !maps(d.Accounts, actual.(State).Accounts)) {
		ops = append(ops, recon.Op{Kind: "update", Object: "account files", Impact: schema.Live, Data: d})
	}
	return ops
}

func maps(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// Check implements recon.Subsystem: every hash it will need can be read.
func (s *Subsystem) Check(_ context.Context, ops []recon.Op) error {
	for _, op := range ops {
		d := op.Data.(State)
		for name, ref := range d.Refs {
			if s.o.Secrets == nil {
				return errors.New("no secret store")
			}
			if _, err := s.o.Secrets.Get(ref); err != nil {
				return fmt.Errorf("user %s's password can't be read from the secret store", name)
			}
		}
	}
	return nil
}

// Apply implements recon.Subsystem.
func (s *Subsystem) Apply(_ context.Context, ops []recon.Op) error {
	for _, op := range ops {
		d := op.Data.(State)
		switch op.Object {
		case "login cache":
			sec := login.Secrets{Hashes: map[string]string{}}
			for name, ref := range d.Refs {
				h, err := s.o.Secrets.Get(ref)
				if err != nil {
					return fmt.Errorf("user %s's password: %w", name, err)
				}
				sec.Hashes[name] = string(h)
			}
			u := d.Users
			u.Written = s.o.Now().UTC()
			if err := login.Write(s.o.CacheDir, u, sec, s.o.HelperGID); err != nil {
				return err
			}
			data, _ := json.Marshal(map[string]any{"refs": d.Refs})
			if err := login.WriteFile(filepath.Join(s.o.CacheDir, refsFile), data, 0o600); err != nil {
				return err
			}
		case "account files":
			if err := s.writeAccounts(d); err != nil {
				return err
			}
		}
	}
	return nil
}

// Verify implements recon.Subsystem: the files read back as written. The cache isn't
// must-hold: a stale cache is drift to repair, not a reason to undo a commit.
func (s *Subsystem) Verify(ctx context.Context, desired recon.State) []recon.Drift {
	d := desired.(State)
	got, err := s.Actual(ctx)
	if err != nil {
		return []recon.Drift{{Object: "login cache", Field: "read", Want: "readable", Got: err.Error()}}
	}
	a := got.(State)
	var out []recon.Drift
	if d.key() != a.key() {
		out = append(out, recon.Drift{Object: "login cache", Field: "content", Want: fmt.Sprintf("%d users", len(d.Users.Users)), Got: fmt.Sprintf("%d users", len(a.Users.Users))})
	}
	if s.o.AccountsDir != "" && !maps(s.accountFiles(d.Users), a.Accounts) {
		out = append(out, recon.Drift{Object: "account files", Field: "content", Want: "as written", Got: "different"})
	}
	return out
}

// base reads the system's own account files.
func (s *Subsystem) base(name string) []string {
	data, err := os.ReadFile(filepath.Join(s.o.BaseDir, name))
	if err != nil {
		return nil
	}
	var out []string
	for _, l := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
		if l != "" {
			out = append(out, l)
		}
	}
	return out
}

// accountFiles builds passwd, group and shadow: the system's accounts, then one per user,
// with the CLI as the shell and * as the password, which nothing matches (A-144).
func (s *Subsystem) accountFiles(u login.Users) map[string]string {
	passwd, group, shadow := s.base("passwd"), s.base("group"), s.base("shadow")
	skip := map[string]bool{}
	for _, name := range s.withoutAccount(u) {
		skip[name] = true
	}
	var members []string
	for _, user := range u.Users {
		if skip[user.Name] {
			continue // a system account is never replaced; Alerts says so
		}
		home := "/"
		if s.o.HomeDir != "" {
			home = filepath.ToSlash(filepath.Join(s.o.HomeDir, user.Name))
		}
		passwd = append(passwd, fmt.Sprintf("%s:x:%d:%d:Flintwall user:%s:%s", user.Name, user.UID, s.o.UsersGID, home, s.o.Shell))
		shadow = append(shadow, user.Name+":*:::::::")
		members = append(members, user.Name)
	}
	group = slices.DeleteFunc(group, func(l string) bool { return strings.HasPrefix(l, "flintwall:") })
	group = append(group, fmt.Sprintf("flintwall:x:%d:%s", s.o.UsersGID, strings.Join(members, ",")))
	return map[string]string{
		"passwd": strings.Join(passwd, "\n") + "\n",
		"group":  strings.Join(group, "\n") + "\n",
		"shadow": strings.Join(shadow, "\n") + "\n",
	}
}

func (s *Subsystem) writeAccounts(d State) error {
	files := s.accountFiles(d.Users)
	if err := os.MkdirAll(s.o.AccountsDir, 0o755); err != nil {
		return err
	}
	for _, f := range []string{"group", "passwd", "shadow"} {
		mode := fs.FileMode(0o644)
		if f == "shadow" {
			mode = 0o600
		}
		if err := login.WriteFile(filepath.Join(s.o.AccountsDir, f), []byte(files[f]), mode); err != nil {
			return err
		}
	}
	if s.o.HomeDir != "" {
		for _, u := range d.Users.Users {
			if err := makeHome(filepath.Join(s.o.HomeDir, u.Name), int(u.UID), s.o.UsersGID, s.o.Chown); err != nil {
				return err
			}
		}
	}
	return nil
}

// StatusPaths implements recon.StatusSource.
func (s *Subsystem) StatusPaths() []string {
	return []string{system.UserPath, system.SSHKeyPath, system.RootKeyPath, system.UserSettingsPath, system.GroupPath}
}

// Status implements recon.StatusSource.
func (s *Subsystem) Status(_ context.Context, row schema.EffRow) (map[string]any, error) {
	st, err := login.ReadState(s.o.CacheDir)
	if err != nil {
		return nil, err
	}
	now := s.o.Now()
	switch row.Path() {
	case system.UserPath:
		name := row.Get("name").Str()
		uid, _ := row.Effective().ID(schema.PoolUID, row.ID)
		out := map[string]any{"password": row.Get("password").Str() != "", "uid": uid,
			"last-login-from": "", "previous-login": "", "failed-logins": 0, "locked-until": ""}
		if ll, ok := st.LastLogin[name]; ok {
			out["last-logged-in"] = schema.FormatTime(ll.Time)
			out["last-login-from"] = strings.TrimSpace(ll.From + " " + ll.Channel)
			if p := ll.Previous; p != nil {
				out["previous-login"] = strings.TrimSpace(p.Time.Format(time.RFC3339) + " from " + strings.TrimSpace(p.From+" "+p.Channel))
			}
		}
		failed := 0
		var locked []string
		for k, ts := range st.Failures {
			if u, _ := login.SplitLockKey(k); u == name {
				failed += len(ts)
			}
		}
		for k := range st.Locked {
			if u, src := login.SplitLockKey(k); u == name {
				if until, held := st.LockedUntil2(k, now); held {
					locked = append(locked, src+" until "+until.UTC().Format(time.RFC3339))
				}
			}
		}
		sort.Strings(locked)
		out["failed-logins"], out["locked-until"] = failed, strings.Join(locked, ", ")
		return out, nil
	case system.GroupPath:
		var members []string
		for _, u := range row.Effective().Rows(system.UserPath) {
			if u.Get("group").Str() == row.Get("name").Str() {
				members = append(members, u.Get("name").Str())
			}
		}
		sort.Strings(members)
		return map[string]any{"members": strings.Join(members, ", "), "builtin": false}, nil
	case system.SSHKeyPath, system.RootKeyPath:
		out := map[string]any{"key-type": "", "bits": 0, "fingerprint": "", "last-used": ""}
		if k, err := login.ParsePublicKey(row.Get("key").Str()); err == nil {
			out["key-type"], out["bits"], out["fingerprint"] = k.KindText(), k.Bits, k.Fingerprint()
			if t, ok := st.KeyUsed[k.Fingerprint()]; ok {
				out["last-used"] = t.Format(time.RFC3339)
			}
		}
		return out, nil
	case system.UserSettingsPath:
		var locked []string
		for k := range st.Locked {
			if until, held := st.LockedUntil2(k, now); held {
				u, src := login.SplitLockKey(k)
				locked = append(locked, u+" from "+src+" until "+until.UTC().Format(time.RFC3339))
			}
		}
		sort.Strings(locked)
		if locked == nil {
			locked = []string{}
		}
		return map[string]any{"locked-users": locked}, nil
	}
	return map[string]any{}, nil
}

// ActionPaths implements recon.ActionSource.
func (s *Subsystem) ActionPaths() []string {
	return []string{system.UserPath, system.UserSettingsPath, system.SSHKeyPath}
}

// Action implements recon.ActionSource.
func (s *Subsystem) Action(ctx context.Context, path, name string, row *schema.EffRow, selector string, args map[string]any) (map[string]any, error) {
	switch {
	case path == system.UserPath && name == "unlock":
		if row == nil {
			return nil, recon.BadArg("selector", "E-USER-10", "unlock needs a user")
		}
		user := row.Get("name").Str()
		err := login.UpdateState(s.o.CacheDir, func(st *login.State) error { st.Unlock(user); return nil })
		return map[string]any{"unlocked": user}, err
	case path == system.UserSettingsPath && name == "clear-lockouts":
		n := 0
		err := login.UpdateState(s.o.CacheDir, func(st *login.State) error {
			n = len(st.Locked)
			st.ClearAll()
			return nil
		})
		return map[string]any{"cleared": n}, err
	case path == system.SSHKeyPath && name == "import":
		return s.importKeys(ctx, args)
	}
	return nil, recon.ErrNoAction
}

// importKeys stages one row per key, all or none: every line is checked before any is
// staged.
func (s *Subsystem) importKeys(ctx context.Context, args map[string]any) (map[string]any, error) {
	env := recon.ActionEnvFrom(ctx)
	if env == nil {
		return nil, errors.New("no candidate to stage in")
	}
	user, _ := args["user"].(string)
	cand, _ := args["candidate"].(string)
	lines, _ := args["keys"].([]any)
	var keys []map[string]any
	for i, l := range lines {
		text, _ := l.(string)
		text = strings.TrimSpace(text)
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		k, err := login.ParsePublicKey(text)
		if err != nil {
			return nil, recon.BadArg("keys", "E-USER-11", "line %d: %v", i+1, err)
		}
		row := map[string]any{"user": user, "key": k.Line()}
		if k.Comment != "" {
			row["comment"] = k.Comment
		}
		keys = append(keys, row)
	}
	if len(keys) == 0 {
		return nil, recon.BadArg("keys", "E-USER-11", "no keys to import")
	}
	for _, k := range keys {
		if err := env.Stage(cand, system.SSHKeyPath, k); err != nil {
			return nil, err
		}
	}
	return map[string]any{"staged": len(keys)}, nil
}

// RecordLogin notes a login the core saw: the CLI's session says which key was used, from
// sshd's ExposeAuthInfo (A-143). The helpers record password logins themselves.
func (s *Subsystem) RecordLogin(user, via, source, keyFingerprint string) {
	if user == "" || (via != "ssh" && via != "console") {
		return
	}
	login.UpdateState(s.o.CacheDir, func(st *login.State) error {
		now := s.o.Now().UTC()
		if keyFingerprint != "" {
			if st.KeyUsed == nil {
				st.KeyUsed = map[string]time.Time{}
			}
			st.KeyUsed[keyFingerprint] = now
			from := source
			if a, err := login.ParseSource(source); err == nil {
				from = a.String()
			}
			st.LastLogin[user] = login.LastLogin{Time: now, From: from, Channel: via, Previous: login.Previous(st.LastLogin[user])}
		}
		return nil
	})
}

// rescueRecord is a rescue shell that ran with rescue.log unwritable, as the audit record the core
// could not make then (A-1001). taken is when the core took it; the shell's own time is in the detail.
func rescueRecord(r login.RescueRecord, taken time.Time) recon.AuditRecord {
	if r.Bad != "" {
		return recon.AuditRecord{Time: taken, Event: "shell.unaudited", User: "system", Via: "system", Result: "failed",
			Detail: "a held rescue shell record that doesn't parse: " + r.Bad}
	}
	return recon.AuditRecord{Time: taken, Event: "shell.unaudited", User: r.User, Via: "console", Result: "failed",
		Detail: fmt.Sprintf("a rescue shell (root) opened by %s (uid %d) at %s with the core not answering ran with no line in rescue.log: %s. Recorded late, when the core took the held record",
			r.User, r.UID, r.Time.UTC().Format(time.RFC3339), r.Error)}
}
