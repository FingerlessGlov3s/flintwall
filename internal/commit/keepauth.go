package commit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/login"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/store"
)

// keep-auth (A-347, built by A-1882): activating an older version brings back its config, users and
// keys included, as they were when it was left. With keep-auth=yes the newer core writes this box's
// users, groups, user settings, SSH keys, root's keys and API tokens to a file on the state dataset,
// which every version shares, with the secrets they refer to still sealed under the master key; the
// older core reads it at its start, after the boot's apply and before its API socket opens, so before
// any session, and commits them as the system. The file names the version it is for, so no other
// version applies it.
//
// It fails closed: a file that can't be read, of a newer format, for a config schema this build
// doesn't read, with a row this build doesn't know, or whose commit is refused, is set aside with an
// alarm, and the users the older config had stand, as they would have without keep-auth.

// KeepAuthPaths are the objects carried over: every stored object under /system/user.
var KeepAuthPaths = []string{system.UserPath, system.GroupPath, system.UserSettingsPath, system.SSHKeyPath, system.RootKeyPath, system.TokenPath}

// keepAuthAlarm is the alarm a carry that was not applied raises.
const keepAuthAlarm = "keep-auth"

type keepAuthDoc struct {
	Format        int                        `json:"format"`
	From          string                     `json:"from-version"`
	For           string                     `json:"for-version"`
	BE            string                     `json:"for-be"`
	By            string                     `json:"by"`
	Revision      int                        `json:"revision"`
	Written       time.Time                  `json:"written"`
	SchemaVersion int                        `json:"schema-version"`
	Objects       map[string]json.RawMessage `json:"objects"`
	// TOTP is each carried user's confirmed TOTP enrolment, by name: a user without one has none
	// after the carry either, so an enrolment removed on the newer version (a lost phone) doesn't
	// come back.
	TOTP    map[string]json.RawMessage `json:"totp"`
	Secrets map[string]json.RawMessage `json:"secrets"`
}

// KeepAuthSummary lists what a config's users and keys are, one line each, as an activation's preview
// shows them.
func KeepAuthSummary(cfg *schema.Config) []string {
	userName := map[string]string{}
	var out []string
	for _, r := range cfg.Rows(system.UserPath) {
		userName[r.ID] = r.Get("name").Str()
		l := "user " + r.Get("name").Str() + ", group " + r.Get("group").Str()
		if !r.Get("password").IsZero() {
			l += ", with a password"
		}
		if r.Get("disabled").Bool() {
			l += ", disabled"
		}
		out = append(out, l)
	}
	for _, r := range cfg.Rows(system.GroupPath) {
		out = append(out, "group "+r.Get("name").Str())
	}
	key := func(k string) string {
		f := strings.Fields(k)
		if len(f) < 2 {
			return k
		}
		return f[0] + " ..." + f[1][max(0, len(f[1])-12):]
	}
	for _, r := range cfg.Rows(system.SSHKeyPath) {
		out = append(out, "ssh key "+key(r.Get("key").Str())+" of user "+userName[r.Get("user").Str()])
	}
	for _, r := range cfg.Rows(system.RootKeyPath) {
		out = append(out, "root key "+key(r.Get("key").Str()))
	}
	for _, r := range cfg.Rows(system.TokenPath) {
		out = append(out, "api token "+r.Get("name").Str()+" of user "+userName[r.Get("user").Str()])
	}
	if _, ok := cfg.Row(system.UserSettingsPath, schema.SingletonID); ok {
		out = append(out, "the password and lockout settings")
	}
	return out
}

// keepAuthFile is where the file goes, or "" when this core keeps none.
func (e *Engine) keepAuthFile() string { return e.opts.KeepAuthFile }

// buildKeepAuth makes the file's document from a config.
func (e *Engine) buildKeepAuth(cfg *schema.Config, rev int, forVersion, be, by string) (*keepAuthDoc, error) {
	doc := &keepAuthDoc{Format: store.KeepAuthFormat, From: e.opts.Version, For: forVersion, BE: be, By: by, Revision: rev,
		Written: e.now().UTC(), SchemaVersion: schema.Version, Objects: map[string]json.RawMessage{}, Secrets: map[string]json.RawMessage{}}
	snap := cfg.Snapshot()
	only := schema.EmptyConfig().Edit()
	for _, p := range KeepAuthPaths {
		rows, ok := snap.Objects[p]
		if !ok {
			continue
		}
		raw, err := json.Marshal(rows)
		if err != nil {
			return nil, err
		}
		doc.Objects[p] = raw
		for _, r := range cfg.Rows(p) {
			only.Put(p, r)
		}
	}
	refs := only.Done().SecretRefs(e.reg)
	doc.TOTP = map[string]json.RawMessage{}
	totpMu.Lock()
	m, err := e.loadTOTP()
	totpMu.Unlock()
	if err != nil {
		return nil, fmt.Errorf("the TOTP enrolments can't be read: %w", err)
	}
	for _, r := range cfg.Rows(system.UserPath) {
		rec := m[r.Get("name").Str()]
		if rec == nil || rec.Secret == "" {
			continue // an enrolment not yet confirmed is not one
		}
		c := *rec
		c.Pending = ""
		raw, err := json.Marshal(&c)
		if err != nil {
			return nil, err
		}
		doc.TOTP[r.Get("name").Str()] = raw
		refs = append(refs, c.Secret)
	}
	for _, ref := range refs {
		sealed, err := e.secrets.Sealed(ref)
		if err != nil {
			return nil, fmt.Errorf("the secret %s a user or key refers to can't be read: %w", ref, err)
		}
		doc.Secrets[ref] = sealed
	}
	return doc, nil
}

func (e *Engine) saveKeepAuth(doc *keepAuthDoc) error {
	b, err := json.MarshalIndent(doc, "", " ")
	if err != nil {
		return err
	}
	f := e.keepAuthFile()
	if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
		return err
	}
	return store.WriteAtomic(f, b, 0o600)
}

// KeepAuth is an activation's keep-auth=yes: with write, the file for the version named, as this
// box's users and keys are now; without, nothing is written. Either way it answers what would be
// carried. The actor's permission to activate was checked by the action.
func (e *Engine) KeepAuth(a Actor, forVersion, be string, write bool) ([]string, error) {
	if e.keepAuthFile() == "" {
		return nil, errors.New("this core keeps no keep-auth file")
	}
	rev, cfg := e.Running()
	doc, err := e.buildKeepAuth(cfg, rev, forVersion, be, a.User)
	if err != nil {
		return nil, err
	}
	if write {
		if err := e.saveKeepAuth(doc); err != nil {
			return nil, fmt.Errorf("the users and keys can't be written for %s: %w", be, err)
		}
		en := a.entry("update.keep-auth")
		en.Commit, en.Result = rev, "success"
		en.Detail = fmt.Sprintf("users and keys of revision %d written for %s (%s), %d secrets sealed", rev, be, forVersion, len(doc.Secrets))
		e.mustAudit(en)
	}
	return KeepAuthSummary(cfg), nil
}

// DropKeepAuth removes a keep-auth file this version wrote, as when another activation, without
// keep-auth, or a cancel replaces the one that asked for it. It says whether there was one.
func (e *Engine) DropKeepAuth(a Actor) bool {
	f := e.keepAuthFile()
	if f == "" {
		return false
	}
	if err := os.Remove(f); err != nil {
		return false
	}
	en := a.entry("update.keep-auth")
	en.Result, en.Detail = "success", "the users and keys written for an older version were removed: they are not carried over"
	e.mustAudit(en)
	return true
}

func (e *Engine) readKeepAuth() (*keepAuthDoc, []byte, error) {
	b, err := os.ReadFile(e.keepAuthFile())
	if err != nil {
		return nil, nil, err
	}
	var num struct {
		Format int `json:"format"`
	}
	if err := json.Unmarshal(b, &num); err != nil {
		return nil, b, fmt.Errorf("it can't be read: %w", err)
	}
	if err := store.CheckFormat("the keep-auth file", num.Format, store.KeepAuthFormat); err != nil {
		return nil, b, err
	}
	var doc keepAuthDoc
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, b, fmt.Errorf("it can't be read: %w", err)
	}
	return &doc, b, nil
}

// refreshKeepAuth writes a pending keep-auth file again after a commit, so what an older version
// gets is this box's users and keys as they are when it boots, not as they were when the activation
// was asked for: an activation with no trial boots at the next reboot, whenever that is.
func (e *Engine) refreshKeepAuth(rev int, cfg *schema.Config) {
	if e.keepAuthFile() == "" {
		return
	}
	doc, _, err := e.readKeepAuth()
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil || doc.From != e.opts.Version || doc.For == e.opts.Version {
		return // another version's, or one for this version, which its start deals with
	}
	next, err := e.buildKeepAuth(cfg, rev, doc.For, doc.BE, doc.By)
	if err == nil {
		err = e.saveKeepAuth(next)
	}
	if err != nil {
		e.log.Error("the users and keys kept for an older version can't be written again after a commit", "error", err)
		e.raiseAlarm(keepAuthAlarm, fmt.Sprintf("the users and keys kept for %s could not be written again after revision %d, so it would get those of revision %d: activate it again with keep-auth=yes. %v", doc.BE, rev, doc.Revision, err))
	}
}

// ApplyKeepAuth is the older core's half, at its start: a file for this version is applied with a
// commit as the system, then removed. Run after the boot's apply and before the API socket opens. A
// file for another version is left alone. A file that is refused is moved aside, with the alarm, so
// it is not tried again at each start, and the users this config has stand.
func (e *Engine) ApplyKeepAuth(ctx context.Context) (applied bool, err error) {
	f := e.keepAuthFile()
	if f == "" {
		return false, nil
	}
	doc, _, rerr := e.readKeepAuth()
	if errors.Is(rerr, fs.ErrNotExist) {
		return false, nil
	}
	if rerr == nil && doc.For != e.opts.Version {
		return false, nil
	}
	usersIn := false
	refuse := func(why error) (bool, error) {
		aside := strings.TrimSuffix(f, ".json") + ".refused-" + e.now().UTC().Format("20060102T150405Z") + ".json"
		os.Rename(f, aside)
		from := "a newer version"
		if doc != nil {
			from = doc.From
		}
		detail := fmt.Sprintf("the users and keys carried over from %s were not applied, so this version's own users and keys stand, as they were when it was left: %v. The file is kept as %s", from, why, aside)
		if usersIn {
			detail = fmt.Sprintf("the users and keys carried over from %s were applied, and their TOTP enrolments were not, so each user's second factor is this version's own, as it was when it was left: %v. Reset the TOTP of each user who enrolled since. The file is kept as %s", from, why, aside)
		}
		e.raiseAlarm(keepAuthAlarm, detail)
		en := System.entry("update.keep-auth")
		en.Result, en.Detail = "failed", detail
		e.mustAudit(en)
		e.log.Error("keep-auth not applied", "error", why)
		return false, why
	}
	if rerr != nil {
		return refuse(rerr)
	}
	for p := range doc.Objects {
		if !slices.Contains(KeepAuthPaths, p) {
			return refuse(fmt.Errorf("it holds %s, which is not a user or key object", p))
		}
	}
	bare, err := json.Marshal(map[string]any{"schema-version": doc.SchemaVersion, "objects": doc.Objects})
	if err != nil {
		return refuse(err)
	}
	carried, problems, err := schema.DecodeConfig(e.reg, bare)
	if err != nil {
		return refuse(err)
	}
	if len(problems) > 0 {
		p := problems[0]
		return refuse(fmt.Errorf("%s %s: %s, and %d more like it: a newer version's rows this one doesn't know", p.Path, p.Field, p.Message, len(problems)-1))
	}
	users := map[string]bool{}
	for _, r := range carried.Rows(system.UserPath) {
		users[r.Get("name").Str()] = true
	}
	totp := map[string]*totpRecord{}
	for name, raw := range doc.TOTP {
		var rec totpRecord
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&rec); err != nil {
			return refuse(fmt.Errorf("the TOTP enrolment of %s can't be read: %w", name, err))
		}
		if !users[name] || rec.Secret == "" {
			return refuse(fmt.Errorf("it holds a TOTP enrolment for %s, which is not a carried user's", name))
		}
		if _, ok := doc.Secrets[rec.Secret]; !ok {
			return refuse(fmt.Errorf("the TOTP secret of %s is not in the file", name))
		}
		totp[name] = &rec
	}
	// Every secret the rows name must come with the file and open with this box's key before
	// anything is stored.
	for _, ref := range carried.SecretRefs(e.reg) {
		if _, ok := doc.Secrets[ref]; !ok && !e.secrets.Has(ref) {
			return refuse(fmt.Errorf("the secret %s is referred to and not in the file", ref))
		}
	}
	for _, ref := range slices.Sorted(maps.Keys(doc.Secrets)) {
		if err := e.secrets.Adopt(ref, doc.Secrets[ref]); err != nil {
			return refuse(err)
		}
	}
	rev, cur := e.Running()
	b := cur.Edit()
	for _, p := range KeepAuthPaths {
		for _, r := range cur.Rows(p) {
			b.Delete(p, r.ID)
		}
		for _, r := range carried.Rows(p) {
			b.Put(p, r)
		}
	}
	target := b.Done()
	diff := changesBetween(e.reg, cur, target)
	if len(diff) == 0 {
		if err := e.carryTOTP(totp); err != nil {
			return refuse(err)
		}
		os.Remove(f)
		e.log.Info("keep-auth: the users and keys carried over are those this version has already", "from", doc.From)
		return true, nil
	}
	a := Actor{User: "system", Via: "keep-auth", Perms: AllPerms()}
	msg := fmt.Sprintf("users and keys carried over from %s (keep-auth, revision %d there, asked for by %s)", doc.From, doc.Revision, doc.By)
	commit := func(dry bool, acks []string) (*Report, error) {
		info, err := e.NewCandidate(a)
		if err != nil {
			return nil, err
		}
		defer e.Discard(a, info.ID)
		if _, err := e.edit(a, info.ID, func(c *candidate, next *draft) ([]store.AuditEntry, error) {
			next.ReplaceAll(diff)
			c.base = rev
			return nil, nil
		}); err != nil {
			return nil, err
		}
		return e.Commit(ctx, Request{Actor: a, Candidate: info.ID, Message: msg, DryRun: dry, Acknowledge: acks})
	}
	// The warnings of the carried rows were accepted on the newer version when they were made, so
	// they are acknowledged here; any other warning is not.
	dry, err := commit(true, nil)
	if err != nil {
		return refuse(err)
	}
	var acks []string
	for _, p := range dry.Problems {
		if p.Severity == schema.SevWarning && slices.Contains(KeepAuthPaths, p.Path) {
			acks = append(acks, p.Code)
		}
	}
	rep, err := commit(false, acks)
	if err == nil && rep.Status != StatusApplied {
		err = fmt.Errorf("the commit was %s: %v", rep.Status, rep.Problems)
	}
	if err != nil {
		return refuse(err)
	}
	if err := e.carryTOTP(totp); err != nil {
		// The users are in; their second factors are this version's own. Said, not hidden.
		usersIn = true
		return refuse(err)
	}
	os.Remove(f)
	e.clearAlarm(keepAuthAlarm)
	e.log.Info("keep-auth: users and keys carried over", "from", doc.From, "rev", rep.Rev)
	return true, nil
}

// keepAuthPending says whether a keep-auth file waits for this version: one for it, or one that can't
// be read, which ApplyKeepAuth decides by refusing it.
func (e *Engine) keepAuthPending() bool {
	if e.keepAuthFile() == "" {
		return false
	}
	doc, _, err := e.readKeepAuth()
	if errors.Is(err, fs.ErrNotExist) {
		return false
	}
	return err != nil || doc.For == e.opts.Version
}

func (e *Engine) bootClock() func() (float64, error) {
	if e.opts.BootClock != nil {
		return e.opts.BootClock
	}
	return login.BootClock
}

// HoldLoginsForKeepAuth holds every login, before the boot's apply, while a keep-auth file waits for
// this version (A-1940, KEEPAUTH-WINDOW-1): the boot's apply writes the login cache from this
// version's own config, and the carry replaces those users a moment later, so a login in between
// would be checked against users this box no longer has. The boot sets the hold before sshd and the
// consoles start; this sets it if the boot didn't, and keeps the boot's deadline if it did. With no
// such file, a hold that is there (the boot's, for another version's file, or one left by a core that
// stopped after its carry) is lifted at once, so a box with nothing to carry is held no longer than
// it takes its core to start.
func (e *Engine) HoldLoginsForKeepAuth() {
	path := e.opts.LoginHold
	if path == "" {
		return
	}
	if !e.keepAuthPending() {
		if h, err := login.LiftHold(path, e.bootClock()); err != nil {
			e.log.Error("the hold on logins can't be lifted", "error", err)
			e.raiseAlarm(keepAuthAlarm, fmt.Sprintf("logins are held for a keep-auth carry that isn't this version's, and the hold can't be lifted, so logins are refused until %d s after boot: %v", int64(h.Until), err))
		} else if h.State != login.NotHeld {
			e.log.Info("keep-auth: no file for this version, so the hold on logins is lifted", "set-by", h.SetBy)
		}
		return
	}
	set, h, err := login.SetHold(path, "core", e.bootClock())
	switch {
	case err != nil:
		// The window this closes is open: said, not hidden.
		e.log.Error("keep-auth: logins can't be held until the carry is applied", "error", err)
		e.raiseAlarm(keepAuthAlarm, fmt.Sprintf("logins could not be held while the users and keys carried over from the newer version were applied, so for a moment at start this version's own users could log in: %v", err))
	case set:
		e.log.Info("keep-auth: logins held until the carry is decided", "until-boot-second", int64(h.Until))
	default:
		e.log.Info("keep-auth: logins are held since boot until the carry is decided", "until-boot-second", int64(h.Until), "set-by", h.SetBy)
	}
}

// LiftLoginHold lifts the hold once the carry is decided, applied or refused (carryErr). A hold that
// had run out before then raises the keep-auth alarm: logins were let in, for a time, against the
// users this version's own config has.
func (e *Engine) LiftLoginHold(carryErr error) {
	path := e.opts.LoginHold
	if path == "" {
		return
	}
	h, err := login.LiftHold(path, e.bootClock())
	if err != nil {
		e.log.Error("the hold on logins can't be lifted", "error", err)
		e.raiseAlarm(keepAuthAlarm, fmt.Sprintf("the hold on logins can't be lifted, so logins are refused until %d s after boot: %v", int64(h.Until), err))
		return
	}
	now, _ := e.bootClock()()
	if h.State != login.Lapsed {
		if h.State == login.Held {
			e.log.Info("keep-auth: the carry is decided, and logins are no longer held", "boot-second", int64(now), "until-boot-second", int64(h.Until))
		}
		return
	}
	detail := fmt.Sprintf("logins were held at start until the users and keys carried over from the newer version were decided, and the hold ran out %d s after boot, %d s before they were, so logins in that time were checked against this version's own users. Check the audit log for logins then", int64(h.Until), max(0, int64(now)-int64(h.Until)))
	if carryErr != nil {
		detail += ". The carry itself: " + carryErr.Error()
	}
	e.raiseAlarm(keepAuthAlarm, detail)
	en := System.entry("update.keep-auth")
	en.Result, en.Detail = "failed", detail
	e.mustAudit(en)
	e.log.Error("keep-auth: the hold on logins ran out before the carry was decided", "until-boot-second", int64(h.Until))
}

// carryTOTP makes the TOTP enrolments the carried ones: every user's is the newer version's, or none.
func (e *Engine) carryTOTP(carried map[string]*totpRecord) error {
	totpMu.Lock()
	defer totpMu.Unlock()
	return e.saveTOTP(carried)
}
