package login

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// Key vectors and fingerprints from OpenSSH's own ssh-keygen -l, not from this package, so a
// mistake in the parser can't also be in the expected answer.
const (
	edKey  = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHEA3bwEl9oOQz+bI/W3p7I+ERfwXwCWSvIy7Ed60/YI test-ed25519"
	edFP   = "SHA256:HutTF8TrmAD05MwyuPCnNdi8HIBIJV6RzXu4h4XSiwc"
	ecKey  = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBFQDPMeb3SON2hpCkhC8w4MYOfUIy7PSxuL/d9flPLWPVPFfmijeCjD771kzw0xqRKUFWzuEevPkTfLyXwzvQQ0= test-ecdsa"
	ecFP   = "SHA256:np23hM4eVH2R0ODhBb+HLBz+65TG7bKjXFaEdAqxOXQ"
	rsaKey = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDI7VEhVcuVv2x22pQYtkbU/uXzHiiurMywgTRGX5uFX2VDK266jsunn4arWO/ADiY0wtkb1gdmtQMzhsZXzchFq+SvrUTbv+50FutMRML4NeNHzE5JvFgQIlYZ4yxkjOg3h2i9kwdKA7g4FiqjXx5xNHxCi4JVcHKCWiQpiH60gzdsZRVtNtCwvBbJjcKNjPQxjIqRU7nGktoZtj/ZEARA6fWbXy2XMKtvKrAN/r6QlKUjk6RaIRdCn8it94fUQVVoOpCv1OgXKSnx2lGK/klktnGptNznqGoaa4gnPZug83gFzr4v7KXb4LRAr9Hl4H+YxvSVJdAxk//Z5c5ZY30M/SH2jqcTL7ETYtA2P/PIHvhwvVFJIU6z27b9o+DvCEUni7P2tevupX9l+tgYMTwTNfJ3B+WMBQ4ecZl7R2yhM3IGqP5Sbdj8UoemBdtApVLBCOxIxQsYfr9iPio8Ets9ItYS356k3Tdnssi2Pzz6whKdj0n/qV+DUBy13UJs+3E= test-rsa"
	rsaFP  = "SHA256:RoXJDMhpJ3VGOcUfKDxt56y3HBn+i1P2K8c8k7cvJzk"
	// ssh-keygen -k -f test.krl k_rsa.pub, in base64.
	krl = "U1NIS1JMCgAAAAABAAAAAAAAAAAAAAAAau0imwAAAAAAAAAAAAAAAAAAAAACAAABmwAAAZcAAAAHc3NoLXJzYQAAAAMBAAEAAAGBAMjtUSFVy5W/bHbalBi2RtT+5fMeKK6szLCBNEZfm4VfZUMrbrqOy6efhqtY78AOJjTC2RvWB2a1AzOGxlfNyEWr5K+tRNu/7nQW60xEwvg140fMTkm8WBAiVhnjLGSM6DeHaL2TB0oDuDgWKqNfHnE0fEKLglVwcoJaJCmIfrSDN2xlFW020LC8FsmNwo2M9DGMipFTucaS2hm2P9kQBEDp9ZtfLZcwq28qsA3+vpCUpSOTpFohF0KfyK33h9RBVWg6kK/U6BcpKfHaUYr+SWS2cam03OeoahpriCc9m6DzeAXOvi/spdvgtECv0eXgf5jG9JUl0DGT/9nlzlljfQz9IfaOpxMvsRNi0DY/88ge+HC9UUkhTrPbtv2j4O8IRSeLs/a16+6lf2X62BgxPBM18ncH5YwFDh5xmXtHbKEzcgao/lJt2PxSh6YF20ClUsEI7EjFCxh+v2I+KjwS2z0i1hLfnqTdN2eyyLY/PPrCEp2PSf+pX4NQHLXdQmz7cQ=="
)

func randomPassword(t *testing.T) string {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func TestPasswordHash(t *testing.T) {
	pw := randomPassword(t)
	h, err := HashPassword([]byte(pw))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(h), "$argon2id$v=19$m=65536,t=3,p=4$") {
		t.Fatalf("not RFC 9106's second option: %s", h)
	}
	if strings.Contains(string(h), pw) {
		t.Fatal("the hash holds the password")
	}
	if !VerifyPassword(h, []byte(pw)) {
		t.Fatal("the right password doesn't verify")
	}
	if VerifyPassword(h, []byte(pw+"x")) || VerifyPassword(h, nil) {
		t.Fatal("a wrong password verifies")
	}
	if VerifyPassword([]byte("$2y$10$notargon"), []byte(pw)) {
		t.Fatal("a hash that isn't argon2id matched")
	}
	if _, err := HashPassword(nil); err == nil {
		t.Fatal("a blank password was hashed")
	}
}

func TestParsePublicKey(t *testing.T) {
	for _, c := range []struct {
		line, fp, typ string
		bits          int
	}{
		{edKey, edFP, "ssh-ed25519", 256},
		{ecKey, ecFP, "ecdsa-sha2-nistp256", 256},
		{rsaKey, rsaFP, "ssh-rsa", 3072},
	} {
		k, err := ParsePublicKey(c.line)
		if err != nil {
			t.Fatalf("%s: %v", c.typ, err)
		}
		if k.Fingerprint() != c.fp || k.Bits != c.bits || k.Type != c.typ {
			t.Errorf("%s: got %s %d %s, ssh-keygen says %s %d", c.typ, k.Fingerprint(), k.Bits, k.Type, c.fp, c.bits)
		}
		if strings.Contains(k.Line(), "test-") {
			t.Errorf("%s: the line keeps the comment", c.typ)
		}
	}
	ed := strings.Fields(edKey)
	for name, line := range map[string]string{
		"dsa":            "ssh-dss " + ed[1],
		"options":        `from="192.0.2.0/24" ` + edKey,
		"bad base64":     "ssh-ed25519 !!!notbase64",
		"wrong name":     "ssh-rsa " + ed[1],
		"two lines":      edKey + "\n" + edKey,
		"unknown type":   "ssh-foo " + ed[1],
		"cut short":      "ssh-ed25519 " + ed[1][:20],
		"no key at all":  "ssh-ed25519",
		"a certificate":  "ssh-ed25519-cert-v01@openssh.com " + ed[1],
		"comment as key": "test-ed25519",
	} {
		if _, err := ParsePublicKey(line); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), ed[1][:16]) {
			t.Errorf("%s: the error quotes the key: %v", name, err)
		}
	}
	if _, err := ParsePublicKey("ssh-dss " + ed[1]); err == nil || !strings.Contains(err.Error(), "DSA") {
		t.Errorf("DSA isn't refused by name: %v", err)
	}
}

func TestRevokedKeys(t *testing.T) {
	data, err := CheckRevokedKeys(krl)
	if err != nil || !strings.HasPrefix(string(data), "SSHKRL\n\x00") {
		t.Fatalf("ssh-keygen's KRL refused: %v", err)
	}
	if _, err := CheckRevokedKeys("aGVsbG8gd29ybGQgdGhpcyBpcyBub3QgYSBrcmwgYXQgYWxs"); err == nil {
		t.Fatal("base64 that isn't a KRL was accepted")
	}
	list, err := CheckRevokedKeys(edKey + "\n\n" + rsaKey + "\n")
	if err != nil || strings.Count(string(list), "\n") != 2 || strings.Contains(string(list), "test-") {
		t.Fatalf("a list of keys: %q %v", list, err)
	}
	if _, err := CheckRevokedKeys(edKey + "\nnot a key at all\n"); err == nil {
		t.Fatal("a list with a bad line was accepted")
	}
}

type fixture struct {
	t     *testing.T
	dir   string
	pw    string
	cache *Cache
	now   time.Time
	// The fake boot clock (A-3610): the boot clock is now minus base, in a boot called bootID. Time passing
	// moves both clocks; stepWall moves the wall clock only; reboot starts another boot, a minute old.
	base   time.Time
	bootID string
}

// stepWall moves the wall clock by d with no time passing, as the first sync of a clock that was wrong does.
func (f *fixture) stepWall(d time.Duration) { f.now, f.base = f.now.Add(d), f.base.Add(d) }

// reboot starts another boot, with the wall clock going on.
func (f *fixture) reboot() { f.bootID, f.base = f.bootID+"+", f.now.Add(-time.Minute) }

func newFixture(t *testing.T, lock Lockout) *fixture {
	f := &fixture{t: t, dir: t.TempDir(), pw: randomPassword(t), now: time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)}
	f.base, f.bootID = f.now.Add(-time.Hour), "boot-1"
	was := BootNow
	BootNow = func() (BootTime, bool) { return BootTime{ID: f.bootID, Clock: f.now.Sub(f.base).Seconds()}, true }
	t.Cleanup(func() { BootNow = was })
	h, err := HashPassword([]byte(f.pw))
	if err != nil {
		t.Fatal(err)
	}
	users := Users{Revision: 7, Settings: lock, Users: []User{
		{Name: "alice", UID: 2000, Group: "full", Allowed: []string{"192.0.2.0/24", "2001:db8:1::/48"}, Channels: []string{"console", "ssh"},
			Principals: []string{"alice", "ops"}, HasPass: true,
			Keys: []Key{
				{Key: strings.Join(strings.Fields(edKey)[:2], " "), Fingerprint: edFP},
				{Key: strings.Join(strings.Fields(ecKey)[:2], " "), Fingerprint: ecFP, AllowedFrom: []string{"::ffff:192.0.2.0/124"}, VerifyRequired: true},
				{Key: strings.Join(strings.Fields(rsaKey)[:2], " "), Fingerprint: rsaFP, Expires: f.now.Add(-time.Hour)},
			}},
		{Name: "bob", UID: 2001, Group: "read", Allowed: []string{"198.51.100.0/24"}, Channels: []string{"api"}, HasPass: true},
		{Name: "carol", UID: 2002, Group: "full", Allowed: []string{"0.0.0.0/0", "::/0"}, Channels: []string{"console", "ssh"}, Disabled: true, HasPass: true},
	}}
	if err := Write(f.dir, users, Secrets{Revision: 7, Hashes: map[string]string{"alice": string(h), "bob": string(h), "carol": string(h)}}, -1); err != nil {
		t.Fatal(err)
	}
	if f.cache, err = Open(f.dir, true); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) try(user, pw, source, channel string) error {
	f.t.Helper()
	return f.cache.CheckPassword(Request{User: user, Password: []byte(pw), Source: source, Channel: channel, Now: f.now})
}

func refused(err error) bool {
	var r *Refusal
	return errors.As(err, &r)
}

func TestCheckPassword(t *testing.T) {
	f := newFixture(t, Lockout{Threshold: 3, Window: 15 * time.Minute, Duration: 15 * time.Minute, IPv6Prefix: 64})
	ok := func(name string, err error) {
		t.Helper()
		if err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
	}
	no := func(name string, err error) {
		t.Helper()
		if !refused(err) {
			t.Errorf("%s: not refused: %v", name, err)
		}
	}
	ok("right password, IPv4", f.try("alice", f.pw, "192.0.2.10", "ssh"))
	no("wrong password, IPv4", f.try("alice", f.pw+"x", "192.0.2.10", "ssh"))
	ok("right password, IPv6", f.try("alice", f.pw, "2001:db8:1::10", "ssh"))
	ok("right password, IPv4-mapped", f.try("alice", f.pw, "::ffff:192.0.2.11", "ssh"))
	no("right password, from outside allowed-address", f.try("alice", f.pw, "203.0.113.5", "ssh"))
	no("right password, IPv6 outside", f.try("alice", f.pw, "2001:db8:2::10", "ssh"))
	no("right password, a channel the group can't use", f.try("bob", f.pw, "198.51.100.1", "ssh"))
	ok("the same user on its own channel", f.try("bob", f.pw, "198.51.100.1", "api"))
	no("disabled user", f.try("carol", f.pw, "192.0.2.1", "ssh"))
	no("no such user", f.try("mallory", f.pw, "192.0.2.1", "ssh"))
	no("no source", f.try("alice", f.pw, "", "ssh"))
	ok("console needs no source", f.try("alice", f.pw, "", "console"))
	no("console still checks the password", f.try("alice", f.pw+"x", "", "console"))

	st, err := ReadState(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	if ll := st.LastLogin["alice"]; ll.Channel != "console" || ll.From != "" {
		t.Errorf("last login: %+v", ll)
	}
	// The one before is kept, for the login summary, which shows the last login but this one.
	if p := st.LastLogin["alice"].Previous; p == nil || p.From != "192.0.2.11" || p.Previous != nil {
		t.Errorf("previous login: %+v", p)
	}
}

func TestLockout(t *testing.T) {
	f := newFixture(t, Lockout{Threshold: 3, Window: 15 * time.Minute, Duration: 15 * time.Minute, IPv6Prefix: 64})
	for i := 0; i < 3; i++ {
		if err := f.try("alice", "wrong", "2001:db8:1::10", "ssh"); !refused(err) {
			t.Fatal(err)
		}
	}
	if err := f.try("alice", f.pw, "2001:db8:1::10", "ssh"); !refused(err) {
		t.Fatal("not locked out after three failures")
	}
	if err := f.try("alice", f.pw, "2001:db8:1:0:ffff::99", "ssh"); !refused(err) {
		t.Fatal("another address in the same /64 isn't locked")
	}
	if err := f.try("alice", f.pw, "2001:db8:1:1::10", "ssh"); err != nil {
		t.Fatalf("another /64 is locked: %v", err)
	}
	if err := f.try("alice", f.pw, "192.0.2.10", "ssh"); err != nil {
		t.Fatalf("IPv4 is locked: %v", err)
	}
	if err := f.try("alice", f.pw, "", "console"); err != nil {
		t.Fatalf("the console is locked: %v", err)
	}
	if lines := f.cache.KeyLines("alice", "2001:db8:1::77", f.now); len(lines) != 0 {
		t.Fatalf("a locked source still gets keys: %v", lines)
	}
	if lines := f.cache.KeyLines("alice", "2001:db8:1:1::77", f.now); len(lines) == 0 {
		t.Fatal("an unlocked source gets no keys")
	}
	f.now = f.now.Add(16 * time.Minute)
	if err := f.try("alice", f.pw, "2001:db8:1::10", "ssh"); err != nil {
		t.Fatalf("still locked after lockout-duration: %v", err)
	}

	// IPv4 counts each address alone.
	for i := 0; i < 3; i++ {
		f.try("alice", "wrong", "192.0.2.20", "ssh")
	}
	if err := f.try("alice", f.pw, "192.0.2.20", "ssh"); !refused(err) {
		t.Fatal("IPv4 not locked")
	}
	if err := f.try("alice", f.pw, "192.0.2.21", "ssh"); err != nil {
		t.Fatalf("the next IPv4 address is locked: %v", err)
	}
	if err := UpdateState(f.dir, func(s *State) error { s.Unlock("alice"); return nil }); err != nil {
		t.Fatal(err)
	}
	if err := f.try("alice", f.pw, "192.0.2.20", "ssh"); err != nil {
		t.Fatalf("unlock didn't: %v", err)
	}
}

func TestLockoutOff(t *testing.T) {
	f := newFixture(t, Lockout{Threshold: 0, Window: time.Minute, Duration: time.Minute, IPv6Prefix: 64})
	for i := 0; i < 10; i++ {
		f.try("alice", "wrong", "192.0.2.10", "ssh")
	}
	if err := f.try("alice", f.pw, "192.0.2.10", "ssh"); err != nil {
		t.Fatalf("locked with lockout-threshold=0: %v", err)
	}
}

func TestKeyLines(t *testing.T) {
	f := newFixture(t, Lockout{Threshold: 3, Window: time.Minute, Duration: time.Minute, IPv6Prefix: 64})
	lines := f.cache.KeyLines("alice", "192.0.2.10", f.now)
	want := []string{
		`restrict,pty,from="192.0.2.0/24,2001:db8:1::/48" ` + strings.Join(strings.Fields(edKey)[:2], " "),
		`restrict,pty,from="192.0.2.0/28",verify-required ` + strings.Join(strings.Fields(ecKey)[:2], " "),
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
	// The expired key is left out, and a key expiring later carries expiry-time as well.
	f.cache.Users.Users[0].Keys[2].Expires = f.now.Add(time.Hour)
	lines = f.cache.KeyLines("alice", "192.0.2.10", f.now)
	if len(lines) != 3 || !strings.Contains(lines[2], `expiry-time="20261106130000Z"`) {
		t.Fatalf("expiry: %v", lines)
	}
	for _, u := range []string{"carol", "bob", "mallory"} {
		if l := f.cache.KeyLines(u, "192.0.2.10", f.now); len(l) != 0 {
			t.Errorf("%s gets keys: %v", u, l)
		}
	}
	p := f.cache.PrincipalLines("alice", "192.0.2.10", f.now)
	if len(p) != 2 || p[1] != `restrict,pty,from="192.0.2.0/24,2001:db8:1::/48" ops` {
		t.Fatalf("principals: %v", p)
	}
	if p := f.cache.PrincipalLines("carol", "192.0.2.10", f.now); len(p) != 0 {
		t.Fatalf("a disabled user's principals: %v", p)
	}
}

func TestSourceForms(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.10":         "192.0.2.10",
		"::ffff:192.0.2.10":  "192.0.2.10",
		"fe80::1%eth0":       "fe80::1",
		"2001:DB8::1":        "2001:db8::1",
		"2001:db8:0:0:1::99": "2001:db8::1:0:0:99",
	} {
		a, err := ParseSource(in)
		if err != nil || a.String() != want {
			t.Errorf("%s: %v %v", in, a, err)
		}
	}
	a, _ := ParseSource("2001:db8:1:2:3:4:5:6")
	if k := SourceKey(a, 64); k != "2001:db8:1:2::/64" {
		t.Errorf("source key %s", k)
	}
	b, _ := ParseSource("::ffff:192.0.2.10")
	if !InPrefixes(b, []string{"::ffff:192.0.2.0/120"}) || !InPrefixes(b, []string{"192.0.2.0/24"}) {
		t.Error("a mapped address isn't in its own prefix, in either spelling")
	}
	if InPrefixes(b, []string{"192.0.3.0/24", "2001:db8::/32"}) {
		t.Error("a mapped address is in another prefix")
	}
}

func TestCacheVersion(t *testing.T) {
	f := newFixture(t, Lockout{})
	if err := Write(f.dir, Users{}, Secrets{}, -1); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(f.dir, true); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(f.dir+"/"+UsersFile, []byte(`{"version":99,"users":[]}`), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(f.dir, false); err == nil {
		t.Fatal("a cache from another version was read")
	}
}

// Wrong verification codes keep counting across password logins. A right password clears the
// password's failures, so if codes counted among them, an attacker holding the password would
// get a clean count at every new login and guess codes without end (A-502).
func TestSecondFactorFailuresSurviveRightPasswords(t *testing.T) {
	f := newFixture(t, Lockout{Threshold: 3, Window: 15 * time.Minute, Duration: 15 * time.Minute, IPv6Prefix: 64})
	src := "2001:db8:1::10"
	for i := 0; i < 2; i++ {
		if err := f.try("alice", f.pw, src, "ssh"); err != nil {
			t.Fatal(err)
		}
		if locked, err := f.cache.RecordSecondFactorFailure("alice", src, "ssh", f.now); err != nil || locked {
			t.Fatalf("failure %d: %v %v", i+1, locked, err)
		}
	}
	if err := f.try("alice", f.pw, src, "ssh"); err != nil {
		t.Fatal(err)
	}
	if locked, _ := f.cache.RecordSecondFactorFailure("alice", src, "ssh", f.now); !locked {
		t.Fatal("three wrong codes, each after a right password, didn't lock the source out")
	}
	if err := f.try("alice", f.pw, src, "ssh"); !refused(err) {
		t.Fatal("a locked-out source took the right password")
	}
	// The controls: a right code starts the count again, and the console is never counted.
	f.now = f.now.Add(16 * time.Minute)
	f.cache.RecordSecondFactorFailure("alice", src, "ssh", f.now)
	f.cache.RecordSecondFactorFailure("alice", src, "ssh", f.now)
	if err := f.cache.ClearSecondFactorFailures("alice", src, "ssh"); err != nil {
		t.Fatal(err)
	}
	if locked, _ := f.cache.RecordSecondFactorFailure("alice", src, "ssh", f.now); locked {
		t.Fatal("a right code didn't clear the wrong ones")
	}
	for i := 0; i < 5; i++ {
		if locked, _ := f.cache.RecordSecondFactorFailure("alice", "", "console", f.now); locked {
			t.Fatal("the console was locked out")
		}
	}
}

// Lockout-window is the counting window, whatever lockout-duration is. Five slow misses
// 20 minutes apart never put 5 inside a one-minute window, so none locks, however long the
// lockout would last. The positive control: five misses inside the window do lock.
func TestLockoutWindowShorterThanDuration(t *testing.T) {
	for _, src := range []string{"192.0.2.10", "2001:db8:1::10"} {
		f := newFixture(t, Lockout{Threshold: 5, Window: time.Minute, Duration: time.Hour, IPv6Prefix: 64})
		for i := 0; i < 8; i++ {
			if err := f.try("alice", "wrong", src, "ssh"); !refused(err) {
				t.Fatal(err)
			}
			f.now = f.now.Add(10 * time.Minute)
		}
		if err := f.try("alice", f.pw, src, "ssh"); err != nil {
			t.Fatalf("%s: slow misses locked the user out: %v", src, err)
		}
		// Positive control: five inside the window lock for the duration.
		f.now = f.now.Add(time.Minute)
		for i := 0; i < 5; i++ {
			f.try("alice", "wrong", src, "ssh")
			f.now = f.now.Add(5 * time.Second)
		}
		if err := f.try("alice", f.pw, src, "ssh"); !refused(err) {
			t.Fatalf("%s: five misses in the window didn't lock", src)
		}
		f.now = f.now.Add(30 * time.Minute)
		if err := f.try("alice", f.pw, src, "ssh"); !refused(err) {
			t.Fatalf("%s: lockout ended before lockout-duration", src)
		}
	}
}

func TestSecondFactorWindowShorterThanDuration(t *testing.T) {
	f := newFixture(t, Lockout{Threshold: 3, Window: time.Minute, Duration: time.Hour, IPv6Prefix: 64})
	for _, src := range []string{"192.0.2.10", "2001:db8:1::10"} {
		for i := 0; i < 6; i++ {
			locked, err := f.cache.RecordSecondFactorFailure("alice", src, "ssh", f.now)
			if err != nil || locked {
				t.Fatalf("%s: slow wrong codes locked: %v %v", src, locked, err)
			}
			f.now = f.now.Add(20 * time.Minute)
		}
		var locked bool
		for i := 0; i < 3; i++ {
			locked, _ = f.cache.RecordSecondFactorFailure("alice", src, "ssh", f.now)
			f.now = f.now.Add(time.Second)
		}
		if !locked {
			t.Fatalf("%s: three wrong codes in the window didn't lock", src)
		}
		f.now = f.now.Add(2 * time.Hour)
	}
}

// A hash handed in by an installer is refused when checking it would take an absurd
// amount of memory. 64 MiB is what this release makes; the limit is 256 MiB. The controls are
// the limit itself and the hash this release makes.
func TestHashMemoryCap(t *testing.T) {
	salt := "c29tZXNhbHRzb21lc2FsdA"
	key := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	mk := func(m int) string {
		return fmt.Sprintf("$argon2id$v=19$m=%d,t=3,p=4$%s$%s", m, salt, key)
	}
	if !ValidHash(mk(64 * 1024)) {
		t.Fatal("control: a 64 MiB hash was refused")
	}
	if !ValidHash(mk(256 * 1024)) {
		t.Fatal("control: a hash at the limit was refused")
	}
	for _, m := range []int{256*1024 + 1, 4 * 1024 * 1024} {
		if ValidHash(mk(m)) {
			t.Errorf("m=%d accepted", m)
		}
		if m < 1<<20 && VerifyPassword([]byte(mk(m)), []byte("x")) { // not the 4 GiB one: refusing it is the point
			t.Errorf("m=%d verified", m)
		}
	}
}
