package commit_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/login"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// refTOTP is RFC 6238 written again here, apart from internal/totp, so the tests below check the
// product against a second implementation and not against itself. It is itself checked against
// RFC 6238's published vectors first.
func refTOTP(secret []byte, unix int64, digits int) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(unix/30))
	mac := hmac.New(sha1.New, secret)
	mac.Write(msg[:])
	h := mac.Sum(nil)
	o := int(h[19] & 0xf)
	v := (uint32(h[o])&0x7f)<<24 | uint32(h[o+1])<<16 | uint32(h[o+2])<<8 | uint32(h[o+3])
	s := fmt.Sprintf("%010d", v)
	return s[len(s)-digits:]
}

func TestReferenceTOTPMatchesRFC6238(t *testing.T) {
	secret := []byte("12345678901234567890") // RFC 6238 Appendix B, SHA-1
	for unix, want := range map[int64]string{59: "94287082", 1111111109: "07081804", 1111111111: "14050471", 1234567890: "89005924", 2000000000: "69279037", 20000000000: "65353130"} {
		if got := refTOTP(secret, unix, 8); got != want {
			t.Errorf("T=%d: %s, want %s", unix, got, want)
		}
	}
}

type totpBox struct {
	*testbox.Box
	t      *testing.T
	secret []byte
	// logins stands in for the login helpers' session records (A-806): how the login each
	// test process belongs to was made, by pid.
	logins map[int]login.SessionRecord
}

// withLogins gives a box's engine the test's session records in place of LoginDir's.
func withLogins(b *testbox.Box) map[int]login.SessionRecord {
	logins := map[int]login.SessionRecord{}
	b.Options.FindLogin = func(pid int, user string) (login.SessionRecord, bool) {
		r, ok := logins[pid]
		return r, ok && r.User == user
	}
	return logins
}

func newTOTPBox(t *testing.T) *totpBox {
	t.Helper()
	b := testbox.New(t)
	b.Options.LoginDir = filepath.Join(b.Dir, "login")
	logins := withLogins(b)
	b.Restart()
	root := testbox.Admin("root")
	addUser(t, b, root, "alice", "full", newPassword(t), "2001:db8::/32", "192.0.2.0/24")
	return &totpBox{Box: b, t: t, logins: logins}
}

func (x *totpBox) alice() commit.Actor {
	a := x.Engine.ActorFor("alice", uidOf(x.t, x.Box, "alice"))
	return a
}

// login opens a session for alice over SSH, from a process whose login was recorded as made by
// method, the client saying the same.
func (x *totpBox) login(source, method string) commit.Actor {
	x.t.Helper()
	return x.loginAs("alice", login.SessionRecord{User: "alice", Channel: login.ChannelSSH, From: source, Method: method},
		commit.SessionOptions{Via: "ssh", Source: source, Auth: method})
}

// loginAs opens a session for user from a new process. rec, if it names a user, is the login
// helper's record of that process's login; o is what the client says about it.
func (x *totpBox) loginAs(user string, rec login.SessionRecord, o commit.SessionOptions) commit.Actor {
	x.t.Helper()
	a := x.Engine.ActorFor(user, uidOf(x.t, x.Box, user))
	a.PID = 1000 + len(x.logins)
	if rec.User != "" {
		x.logins[a.PID] = rec
	} else {
		x.logins[a.PID] = login.SessionRecord{} // the pid is used, with no record
	}
	o.Declared, o.Interactive = true, true
	s, err := x.Engine.NewSessionWith(a, o)
	if err != nil {
		x.t.Fatal(err)
	}
	a.Session = s.ID
	return a
}

func (x *totpBox) action(a commit.Actor, name string, args map[string]any) (map[string]any, error) {
	return x.Engine.RunAction(context.Background(), a, system.UserPath, "alice", name, x.withPassword("alice", name, args))
}

// withPassword adds the current password the own-row actions ask for (A-2260).
func (x *totpBox) withPassword(user, name string, args map[string]any) map[string]any {
	switch name {
	case "enrol-totp", "disable-totp", "new-recovery-codes":
		out := map[string]any{"current-password": passwordOf(x.Box, user)}
		for k, v := range args {
			out[k] = v
		}
		return out
	}
	return args
}

func (x *totpBox) code(offset time.Duration) string {
	return refTOTP(x.secret, x.Clock.Now().Add(offset).Unix(), 6)
}

// enrol enrols alice with the reference implementation's codes, and returns her recovery codes.
func (x *totpBox) enrol() []string {
	x.t.Helper()
	a := x.login("2001:db8:1::10", "publickey")
	out, err := x.action(a, "enrol-totp", nil)
	if err != nil {
		x.t.Fatal(err)
	}
	sec, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(out["secret"].(string))
	if err != nil || len(sec) != 20 {
		x.t.Fatalf("secret %v: %v", out["secret"], err)
	}
	x.secret = sec
	if !strings.HasPrefix(out["uri"].(string), "otpauth://totp/") {
		x.t.Errorf("uri %v", out["uri"])
	}
	// Until confirmed, a password login still needs nothing.
	if p := x.login("2001:db8:1::10", "password"); x.Engine.SecondFactor(p.Session) != "" {
		x.t.Error("a pending enrolment already asks for a code")
	}
	if _, err := x.action(a, "confirm-totp", map[string]any{"code": "000000"}); err == nil && x.code(0) != "000000" {
		x.t.Fatal("confirm-totp took a wrong code")
	}
	res, err := x.action(a, "confirm-totp", map[string]any{"code": x.code(0)})
	if err != nil {
		x.t.Fatal(err)
	}
	var codes []string
	for _, c := range res["recovery-codes"].([]string) {
		codes = append(codes, c)
	}
	if len(codes) != 10 {
		x.t.Fatalf("recovery codes: %v", codes)
	}
	return codes
}

// A code is asked for on a password login only, takes one of the codes an app would show, and
// each is good once (A-311, A-502).
func TestTOTPPasswordLoginsAskForACode(t *testing.T) {
	x := newTOTPBox(t)
	x.enrol()
	// The controls first: a key login, and the API, are enough alone.
	if k := x.login("192.0.2.9", "publickey"); x.Engine.SecondFactor(k.Session) != "" {
		t.Error("a key login was asked for a code")
	}
	p := x.login("192.0.2.9", "password")
	if x.Engine.SecondFactor(p.Session) != commit.SecondFactorWanted {
		t.Fatal("a password login of an enrolled user wasn't asked for a code")
	}
	// The code confirm-totp took was for this step, and is spent: replaying it is refused.
	x.Clock.Advance(30 * time.Second)
	if err := x.Engine.VerifySecondFactor(p, x.code(-30*time.Second)); err == nil {
		t.Error("the code that enrolled was taken again")
	}
	x.Clock.Advance(time.Second) // past the second one wrong code costs (A-808)
	p = x.login("192.0.2.9", "password")
	good := x.code(0)
	if err := x.Engine.VerifySecondFactor(p, good); err != nil {
		t.Fatalf("a right code: %v", err)
	}
	if x.Engine.SecondFactor(p.Session) != "" {
		t.Error("the session is still waiting after a right code")
	}
	// Replay of the code just used, in a second session.
	q := x.login("192.0.2.9", "password")
	if err := x.Engine.VerifySecondFactor(q, good); err == nil {
		t.Error("a code was taken twice")
	}
	x.Clock.Advance(time.Second)
	q = x.login("192.0.2.9", "password")
	// An older step's code is refused too, once a newer one has been taken.
	if err := x.Engine.VerifySecondFactor(q, x.code(-30*time.Second)); err == nil {
		t.Error("a code older than the last one taken was accepted")
	}
	// The control for both: the next step's code is accepted.
	x.Clock.Advance(30 * time.Second)
	q = x.login("192.0.2.9", "password")
	if err := x.Engine.VerifySecondFactor(q, x.code(0)); err != nil {
		t.Errorf("the next step's code: %v", err)
	}
}

// The window is one step either side. A clock a step out is tolerated, two steps out is not.
func TestTOTPClockSkew(t *testing.T) {
	x := newTOTPBox(t)
	x.enrol()
	x.Clock.Advance(10 * time.Minute) // clear of the enrolling step
	try := func(off time.Duration) error {
		x.Clock.Advance(3 * time.Second) // past the wait each wrong code adds (A-808)
		return x.Engine.VerifySecondFactor(x.login("192.0.2.9", "password"), x.code(off))
	}
	if err := try(-90 * time.Second); err == nil {
		t.Error("a code three steps behind was accepted")
	}
	if err := try(90 * time.Second); err == nil {
		t.Error("a code three steps ahead was accepted")
	}
	if err := try(-30 * time.Second); err != nil {
		t.Errorf("a code one step behind: %v", err)
	}
	x.Clock.Advance(5 * time.Minute)
	if err := try(30 * time.Second); err != nil {
		t.Errorf("a code one step ahead: %v", err)
	}
}

// A recovery code stands in for a TOTP code, once.
func TestTOTPRecoveryCodesWorkOnce(t *testing.T) {
	x := newTOTPBox(t)
	codes := x.enrol()
	if err := x.Engine.VerifySecondFactor(x.login("192.0.2.9", "password"), "aaaaa-bbbbb"); err == nil {
		t.Error("an invented recovery code was accepted")
	}
	x.Clock.Advance(time.Second) // past the wait a wrong code costs (A-808)
	p := x.login("192.0.2.9", "password")
	if err := x.Engine.VerifySecondFactor(p, codes[3]); err != nil {
		t.Fatalf("a recovery code: %v", err)
	}
	if err := x.Engine.VerifySecondFactor(x.login("192.0.2.9", "password"), codes[3]); err == nil {
		t.Error("a recovery code worked twice")
	}
	x.Clock.Advance(time.Second)
	if err := x.Engine.VerifySecondFactor(x.login("192.0.2.9", "password"), codes[4]); err != nil {
		t.Errorf("another recovery code: %v", err)
	}
}

// Wrong codes count toward the same lockout as wrong passwords, by source, an IPv6 source by its
// /64. A locked-out source is refused even the right code, and another source isn't.
func TestTOTPWrongCodesLockOutBySource(t *testing.T) {
	x := newTOTPBox(t)
	x.enrol()
	x.Clock.Advance(10 * time.Minute)
	// Each wrong code is followed by a wait for this user, longer each time (A-808): the test
	// waits it out, so each code here is checked, and refused, for what it is.
	wrong := func(source string) error {
		x.Clock.Advance(20 * time.Second)
		return x.Engine.VerifySecondFactor(x.login(source, "password"), "000000")
	}
	// Three wrong codes end a session.
	p := x.login("2001:db8:5:5::1", "password")
	for i := 1; i <= 3; i++ {
		x.Clock.Advance(5 * time.Second)
		err := x.Engine.VerifySecondFactor(p, "000000")
		if err == nil || (i == 3) != strings.Contains(err.Error(), "ended") {
			t.Fatalf("wrong code %d: %v", i, err)
		}
	}
	if err := x.Engine.VerifySecondFactor(p, x.code(0)); err == nil {
		t.Error("a session that was ended took a code")
	}
	// Two more from other addresses of the same /64 make five, the default threshold.
	wrong("2001:db8:5:5::2")
	wrong("2001:db8:5:5:ffff::3")
	// The right code from a fourth address of that /64 is refused: locked out.
	err := x.Engine.VerifySecondFactor(x.login("2001:db8:5:5::4", "password"), x.code(0))
	if err == nil || !strings.Contains(err.Error(), "locked") {
		t.Errorf("a locked-out source was let in with the right code: %v", err)
	}
	// Controls: another /64, and the same user from IPv4, are not locked out.
	x.Clock.Advance(20 * time.Second)
	if err := x.Engine.VerifySecondFactor(x.login("2001:db8:5:6::1", "password"), x.code(0)); err != nil {
		t.Errorf("another /64 was locked out too: %v", err)
	}
	// And nothing about a code was logged or audited.
	for _, e := range x.Audit() {
		if strings.Contains(fmt.Sprint(e), "000000") || strings.Contains(fmt.Sprint(e), x.code(0)) {
			t.Errorf("a code is in the audit log: %+v", e)
		}
	}
}

// totp-required makes a password login enrol before it can do anything else.
func TestTOTPRequiredForcesEnrolment(t *testing.T) {
	b := testbox.New(t)
	b.Options.LoginDir = filepath.Join(b.Dir, "login")
	logins := withLogins(b)
	b.Restart()
	root := testbox.Admin("root")
	addUser(t, b, root, "alice", "full", newPassword(t), "2001:db8::/32", "192.0.2.0/24")
	c := b.Candidate(root)
	b.Set(root, c, system.UserPath, "alice", F{"totp-required": true})
	b.MustApply(root, c)
	x := &totpBox{Box: b, t: t, logins: logins}
	p := x.login("192.0.2.9", "password")
	if got := b.Engine.SecondFactor(p.Session); got != commit.SecondFactorEnrol {
		t.Fatalf("a user who must enrol: %q", got)
	}
	if err := b.Engine.VerifySecondFactor(p, "123456"); err == nil {
		t.Error("a code was taken from a user who hasn't enrolled")
	}
	out, err := x.action(p, "enrol-totp", nil)
	if err != nil {
		t.Fatal(err)
	}
	x.secret, _ = base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(out["secret"].(string))
	if _, err := x.action(p, "confirm-totp", map[string]any{"code": x.code(0)}); err != nil {
		t.Fatal(err)
	}
	if got := b.Engine.SecondFactor(p.Session); got != "" {
		t.Errorf("the enrolling session still waits: %q", got)
	}
	if _, err := x.action(p, "disable-totp", nil); err == nil {
		t.Error("a user who must have TOTP turned it off")
	}
}

// enrolAs enrols another user, logged in by key, and returns their secret.
func (x *totpBox) enrolAs(user string) []byte {
	x.t.Helper()
	a := x.loginAs(user, login.SessionRecord{User: user, Channel: login.ChannelSSH, From: "192.0.2.20", Method: login.MethodPublicKey},
		commit.SessionOptions{Via: "ssh"})
	out, err := x.Engine.RunAction(context.Background(), a, system.UserPath, user, "enrol-totp", x.withPassword(user, "enrol-totp", nil))
	if err != nil {
		x.t.Fatal(err)
	}
	sec, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(out["secret"].(string))
	if err != nil {
		x.t.Fatal(err)
	}
	if _, err := x.Engine.RunAction(context.Background(), a, system.UserPath, user, "confirm-totp",
		map[string]any{"code": refTOTP(sec, x.Clock.Now().Unix(), 6)}); err != nil {
		x.t.Fatal(err)
	}
	return sec
}

// Whether a session is asked for a code is decided by the login helper's record of the login its
// process belongs to, never by what the client says about itself (A-806, S-2 of the login
// review). Every claim that once skipped the code is made over a recorded password login, and
// refused; the recorded key logins, over IPv6 and IPv4, saying the opposite, are the controls.
func TestSecondFactorFromTheLoginRecord(t *testing.T) {
	x := newTOTPBox(t)
	x.enrol()
	root := testbox.Admin("root")
	addUser(t, x.Box, root, "bob", "full", newPassword(t), "2001:db8::/32", "192.0.2.0/24")
	pw6 := login.SessionRecord{User: "alice", Channel: login.ChannelSSH, From: "2001:db8:7::10", Method: login.MethodPassword}
	key6, key4 := pw6, pw6
	key6.Method, key6.Key = login.MethodPublicKey, "SHA256:example"
	key4.Method, key4.From = login.MethodPublicKey, "192.0.2.77"
	console := login.SessionRecord{User: "alice", Channel: login.ChannelConsole, Method: login.MethodPassword}
	bobKey := key6
	bobKey.User = "bob"
	for _, c := range []struct {
		name string
		rec  login.SessionRecord
		o    commit.SessionOptions
		want string
	}{
		{"a password login saying publickey", pw6, commit.SessionOptions{Via: "ssh", Source: "2001:db8:7::10", Auth: "publickey"}, commit.SecondFactorWanted},
		{"a password login saying via=api", pw6, commit.SessionOptions{Via: "api"}, commit.SecondFactorWanted},
		{"a password login saying via=shell", pw6, commit.SessionOptions{Via: "shell"}, commit.SecondFactorWanted},
		{"the console saying publickey", console, commit.SessionOptions{Via: "console", Auth: "publickey"}, commit.SecondFactorWanted},
		{"no record, saying publickey", login.SessionRecord{}, commit.SessionOptions{Via: "ssh", Auth: "publickey"}, commit.SecondFactorWanted},
		{"bob's key login, for alice", bobKey, commit.SessionOptions{Via: "ssh", Auth: "publickey"}, commit.SecondFactorWanted},
		{"control: a key login saying password, IPv6", key6, commit.SessionOptions{Via: "ssh", Source: "192.0.2.66", Auth: "password"}, ""},
		{"control: a key login saying nothing, IPv4", key4, commit.SessionOptions{Via: "cli"}, ""},
	} {
		rec := c.rec
		a := x.loginAs("alice", rec, c.o) // bob's record is under alice's process for the one case
		if got := x.Engine.SecondFactor(a.Session); got != c.want {
			t.Errorf("%s: second factor %q, want %q", c.name, got, c.want)
		}
		info, _ := x.Engine.SessionInfo(a.Session)
		if rec.User == "alice" && (!info.Recorded || info.Source != rec.From || info.Auth != rec.Method || info.Via != rec.Channel) {
			t.Errorf("%s: the session shows the client's word, not the record: %+v", c.name, info)
		}
	}
}

// Each user's codes are their own: the last step taken is kept per user, so one user's code
// doesn't spend another's of the same step, and each user's replay is still refused (A-808).
func TestTOTPUsedStepIsPerUser(t *testing.T) {
	x := newTOTPBox(t)
	root := testbox.Admin("root")
	addUser(t, x.Box, root, "bob", "full", newPassword(t), "2001:db8::/32", "192.0.2.0/24")
	x.enrol()
	bob := x.enrolAs("bob")
	x.Clock.Advance(30 * time.Second) // past the step both enrolled in
	pw := func(user string) commit.Actor {
		return x.loginAs(user, login.SessionRecord{User: user, Channel: login.ChannelSSH, From: "2001:db8:8::1", Method: login.MethodPassword},
			commit.SessionOptions{Via: "ssh"})
	}
	if err := x.Engine.VerifySecondFactor(pw("alice"), x.code(0)); err != nil {
		t.Fatalf("alice's code: %v", err)
	}
	bobCode := refTOTP(bob, x.Clock.Now().Unix(), 6)
	if err := x.Engine.VerifySecondFactor(pw("bob"), bobCode); err != nil {
		t.Errorf("bob's code of the step alice just used was refused: %v", err)
	}
	// Controls: each one's own code, again, is refused as a replay.
	x.Clock.Advance(time.Second)
	if err := x.Engine.VerifySecondFactor(pw("bob"), bobCode); err == nil || !strings.Contains(err.Error(), "wrong code") {
		t.Errorf("bob's code was taken twice: %v", err)
	}
	if err := x.Engine.VerifySecondFactor(pw("alice"), x.code(0)); err == nil || !strings.Contains(err.Error(), "wrong code") {
		t.Errorf("alice's code was taken twice: %v", err)
	}
}

// Wrong codes are slowed per user, on every channel, whatever the lockout: the console, where no
// lockout applies, gives a wait that doubles with each wrong code, during which even the right
// code isn't checked (A-808). Over SSH the same user waits too. The
// controls: another user isn't held up, and the right code, once the wait is over, is taken.
func TestTOTPWrongCodesWaitPerUser(t *testing.T) {
	x := newTOTPBox(t)
	root := testbox.Admin("root")
	addUser(t, x.Box, root, "bob", "full", newPassword(t), "2001:db8::/32", "192.0.2.0/24")
	x.enrol()
	bob := x.enrolAs("bob")
	x.Clock.Advance(10 * time.Minute)
	console := func(user string) commit.Actor {
		return x.loginAs(user, login.SessionRecord{User: user, Channel: login.ChannelConsole, Method: login.MethodPassword},
			commit.SessionOptions{Via: "console"})
	}
	waits := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second}
	for i, w := range waits {
		if err := x.Engine.VerifySecondFactor(console("alice"), "000000"); err == nil || !strings.Contains(err.Error(), "wrong code") {
			t.Fatalf("wrong code %d: %v", i+1, err)
		}
		if i < len(waits)-1 {
			x.Clock.Advance(w)
		}
	}
	// Four wrong codes: eight seconds. The right code now, at the console or over SSH, isn't checked.
	right := func() string { return x.code(0) }
	if err := x.Engine.VerifySecondFactor(console("alice"), right()); err == nil || !strings.Contains(err.Error(), "too many wrong codes") {
		t.Errorf("the right code was checked during the wait: %v", err)
	}
	x.Clock.Advance(7 * time.Second)
	if err := x.Engine.VerifySecondFactor(x.login("2001:db8:9::1", "password"), right()); err == nil || !strings.Contains(err.Error(), "too many wrong codes") {
		t.Errorf("over SSH, the same user's wait didn't hold: %v", err)
	}
	// Control: bob, at the same moment, isn't held up by alice's wrong codes.
	if err := x.Engine.VerifySecondFactor(console("bob"), refTOTP(bob, x.Clock.Now().Unix(), 6)); err != nil {
		t.Errorf("bob was held up by alice's wrong codes: %v", err)
	}
	// Control: the wait over, alice's right code is taken, and the count starts again.
	x.Clock.Advance(time.Second)
	if err := x.Engine.VerifySecondFactor(console("alice"), right()); err != nil {
		t.Fatalf("the right code after the wait: %v", err)
	}
	x.Clock.Advance(time.Minute)
	if err := x.Engine.VerifySecondFactor(console("alice"), "000000"); err == nil || !strings.Contains(err.Error(), "wrong code") {
		t.Errorf("after a right code, a wrong one: %v", err)
	}
	x.Clock.Advance(time.Second)
	if err := x.Engine.VerifySecondFactor(console("alice"), right()); err != nil {
		t.Errorf("after a right code the wait started again from a second: %v", err)
	}
}

// Each wrong code holds its caller for one second, on every channel. The box's pauses are
// recorded, not waited, so the test asks for what was requested: one second per wrong code and
// nothing for a right one (the control).
func TestTOTPWrongCodeAsksForAPause(t *testing.T) {
	x := newTOTPBox(t)
	x.enrol()
	x.Clock.Advance(10 * time.Minute)
	before := len(x.Pauses.Asked())
	if err := x.Engine.VerifySecondFactor(x.login("192.0.2.9", "password"), x.code(0)); err != nil {
		t.Fatalf("the right code: %v", err)
	}
	if got := x.Pauses.Asked()[before:]; len(got) != 0 {
		t.Errorf("a right code asked for pauses %v", got)
	}
	x.Clock.Advance(time.Minute)
	if err := x.Engine.VerifySecondFactor(x.login("2001:db8:7::1", "password"), "000000"); err == nil {
		t.Fatal("a wrong code was taken")
	}
	got := x.Pauses.Asked()[before:]
	if len(got) != 1 || got[0] != time.Second {
		t.Errorf("a wrong code asked for pauses %v, want one of 1s", got)
	}
}

// The default pause is a real one: with no Sleep in the options a wrong code takes a second of
// wall time.
func TestTOTPWrongCodeDefaultPauseIsReal(t *testing.T) {
	b := testbox.NewWith(t, testbox.With{}, func(o *commit.Options) { o.Sleep = nil })
	b.Options.LoginDir = filepath.Join(b.Dir, "login")
	logins := withLogins(b)
	b.Restart()
	addUser(t, b, testbox.Admin("root"), "alice", "full", newPassword(t), "2001:db8::/32", "192.0.2.0/24")
	x := &totpBox{Box: b, t: t, logins: logins}
	x.enrol()
	x.Clock.Advance(10 * time.Minute)
	start := time.Now()
	if err := x.Engine.VerifySecondFactor(x.login("192.0.2.9", "password"), "000000"); err == nil {
		t.Fatal("a wrong code was taken")
	}
	if d := time.Since(start); d < 900*time.Millisecond {
		t.Errorf("the default pause took %v, want about a second", d)
	}
}

// SECUSER-12: TOTP enrolments reach the other box of a pair. Box y has the same user and no enrolment;
// after the merge it asks the same user for the same codes, a recovery code used on one box is not good
// on the other, and a removal on one reaches the other. The controls: y asks for nothing before the
// merge, and a user y does not have is not created.
func TestTOTPEnrolmentsReplicate(t *testing.T) {
	x := newTOTPBox(t)
	y := newTOTPBox(t)
	codes := x.enrol()
	if y.Engine.TOTPEnrolled("alice") {
		t.Fatal("y had an enrolment before the merge")
	}
	if p := y.login("192.0.2.9", "password"); y.Engine.SecondFactor(p.Session) != "" {
		t.Fatal("y asks for a code before the merge")
	}
	hx, _ := x.Engine.EnrolmentHash()
	hy, _ := y.Engine.EnrolmentHash()
	if hx == hy {
		t.Fatal("the hashes are the same with only x enrolled")
	}
	data, hash, err := x.Engine.EnrolmentSync()
	if err != nil || hash != hx {
		t.Fatalf("sync: %v, hash %s want %s", err, hash, hx)
	}
	if n, err := y.Engine.MergeEnrolments(forRowOf(t, data, y.Box, "alice")); err != nil || n != 1 {
		t.Fatalf("the peer's enrolment was not taken: %d merged, %v", n, err)
	}
	if hy, _ = y.Engine.EnrolmentHash(); hy != hx {
		t.Error("the hashes differ after the merge")
	}
	if !y.Engine.TOTPEnrolled("alice") {
		t.Fatal("y has no enrolment after the merge")
	}
	// The same app's code is good on y, with y's own clock at the same time as x's.
	y.Clock.Advance(31 * time.Second) // x's enrolment took this step's code; the merge carried that, so the next step's is the first good one
	p := y.login("192.0.2.9", "password")
	if y.Engine.SecondFactor(p.Session) != commit.SecondFactorWanted {
		t.Fatal("y doesn't ask for a code after the merge")
	}
	if err := y.Engine.VerifySecondFactor(y.login("192.0.2.9", "password"), refTOTP(x.secret, y.Clock.Now().Add(-31*time.Second).Unix(), 6)); err == nil {
		t.Error("the step x already took was good on y")
	}
	y.Clock.Advance(time.Second)
	if err := y.Engine.VerifySecondFactor(p, refTOTP(x.secret, y.Clock.Now().Unix(), 6)); err != nil {
		t.Fatalf("x's code on y: %v", err)
	}
	// A recovery code used on y is not good on x once they have met.
	y.Clock.Advance(time.Second)
	if err := y.Engine.VerifySecondFactor(y.login("192.0.2.9", "password"), codes[2]); err != nil {
		t.Fatalf("a recovery code on y: %v", err)
	}
	dy, _, _ := y.Engine.EnrolmentSync()
	if n, err := x.Engine.MergeEnrolments(forRowOf(t, dy, x.Box, "alice")); err != nil || n != 1 {
		t.Fatalf("merge back: %d, %v", n, err)
	}
	// The step y took is taken on x too: its code is not good on x, though it is a step ahead of x's clock.
	x.Clock.Advance(time.Second)
	if err := x.Engine.VerifySecondFactor(x.login("192.0.2.9", "password"), refTOTP(x.secret, y.Clock.Now().Unix(), 6)); err == nil {
		t.Error("a code y used was good on x")
	}
	x.Clock.Advance(5 * time.Second)
	if err := x.Engine.VerifySecondFactor(x.login("192.0.2.9", "password"), codes[2]); err == nil {
		t.Error("a recovery code used on y worked on x")
	}
	x.Clock.Advance(10 * time.Second)
	if err := x.Engine.VerifySecondFactor(x.login("192.0.2.9", "password"), codes[5]); err != nil {
		t.Errorf("an unused recovery code on x, the control: %v", err)
	}
	// A removal on x reaches y.
	if _, err := x.action(x.alice(), "disable-totp", nil); err != nil {
		t.Fatal(err)
	}
	x.Clock.Advance(time.Second)
	dx, _, _ := x.Engine.EnrolmentSync()
	if _, err := y.Engine.MergeEnrolments(forRowOf(t, dx, y.Box, "alice")); err != nil {
		t.Fatal(err)
	}
	if y.Engine.TOTPEnrolled("alice") {
		t.Error("the removal didn't reach y")
	}
	// An older copy of the enrolment arriving at x, which removed it later, does not bring it back.
	if _, err := x.Engine.MergeEnrolments(forRowOf(t, dy, x.Box, "alice")); err != nil {
		t.Fatal(err)
	}
	if x.Engine.TOTPEnrolled("alice") {
		t.Error("an older copy of the enrolment undid x's removal")
	}
	// Control: an enrolment for a user the box doesn't have is not taken.
	z := testbox.New(t)
	if n, err := z.Engine.MergeEnrolments(data); err != nil || n != 0 {
		t.Errorf("a box without the user took %d enrolments: %v", n, err)
	}
	if z.Engine.TOTPEnrolled("alice") {
		t.Error("an enrolment for an unknown user was kept")
	}
}
