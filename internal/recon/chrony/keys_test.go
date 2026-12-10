package chrony

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

const (
	keyRef1  = "secret:01J0000000000000000000KEY1"
	keyRef2  = "secret:01J0000000000000000000KEY2"
	keyPlain = "correct-horse-battery-staple"
)

type fakeSecrets map[string]string

func (f fakeSecrets) Get(ref string) ([]byte, error) {
	if v, ok := f[ref]; ok {
		return []byte(v), nil
	}
	return nil, os.ErrNotExist
}

func keyedSource(addr string, id int, typ, ref string) row {
	f := map[string]any{"address": addr, "key-id": id, "key": ref}
	if typ != "" {
		f["key-type"] = typ
	}
	return row{path: "/system/ntp/client/server", fields: f}
}

func keyedDesired(t *testing.T, rows ...row) State {
	t.Helper()
	st, err := New(Options{Dir: "/var/lib/flintwall/ntp", KeyDir: "/run/flintwall/ntp"}).Desired(effective(t, rows...))
	if err != nil {
		t.Fatal(err)
	}
	return st.(State)
}

// A keyed source names its key on the line, the config names the key file, and the model of the keys
// holds the type and the reference and never the secret. The control is the same source with no key.
func TestKeyedSourceConfig(t *testing.T) {
	both := []row{keyedSource("192.0.2.7", 7, "SHA512", keyRef1), keyedSource("2001:db8::7", 7, "SHA512", keyRef1)}
	d := keyedDesired(t, both...)
	has(t, d.Sources, "server 192.0.2.7 minpoll 6 maxpoll 10 iburst key 7", "server 2001:db8::7 minpoll 6 maxpoll 10 iburst key 7")
	has(t, d.Conf, "keyfile /run/flintwall/ntp/ntp.keys")
	if len(d.Keys) != 1 || d.Keys[0] != (Key{ID: 7, Type: "SHA512", Ref: keyRef1}) {
		t.Errorf("keys %+v: one key for two sources that share it", d.Keys)
	}
	for _, text := range []string{d.Conf, d.Sources, keyLines(d.Keys)} {
		if strings.Contains(text, keyPlain) {
			t.Errorf("the secret is in %q", text)
		}
	}
	// The default type.
	if d := keyedDesired(t, keyedSource("192.0.2.7", 3, "", keyRef1)); len(d.Keys) != 1 || d.Keys[0].Type != "SHA256" {
		t.Errorf("a key with no type: %+v", d.Keys)
	}
	// Control: no key, no key file, no key on the line.
	c := keyedDesired(t, row{path: "/system/ntp/client/server", fields: map[string]any{"address": "192.0.2.7"}})
	if strings.Contains(c.Conf, "keyfile") || strings.Contains(c.Sources, " key ") || len(c.Keys) != 0 {
		t.Errorf("a source with no key: %q %q %v", c.Conf, c.Sources, c.Keys)
	}
	// A disabled keyed source needs no key.
	off := keyedSource("192.0.2.7", 7, "SHA512", keyRef1)
	off.fields["disabled"] = true
	if d := keyedDesired(t, off); len(d.Keys) != 0 || strings.Contains(d.Conf, "keyfile") {
		t.Errorf("a disabled source: %q %v", d.Conf, d.Keys)
	}
	// NTS wins in the writer if a row got past the schema with both: the line has no key.
	n := keyedSource("nts.example.org", 7, "SHA512", keyRef1)
	n.fields["nts"] = true
	if d := keyedDesired(t, n); strings.Contains(d.Sources, " key 7") || len(d.Keys) != 0 {
		t.Errorf("nts and a key: %q %v", d.Sources, d.Keys)
	}
}

// The key file holds one line a key, with the secret, readable by its owner alone; a secret that could
// start another line is refused and nothing is written; no key removes the file.
func TestWriteKeys(t *testing.T) {
	kd := t.TempDir()
	secrets := fakeSecrets{keyRef1: keyPlain, keyRef2: "HEX:00ff10aabbccddeeff00112233445566"}
	s := New(Options{Dir: t.TempDir(), KeyDir: kd, Secrets: secrets})
	d := State{Keys: []Key{{ID: 1, Type: "SHA256", Ref: keyRef1}, {ID: 9, Type: "AES128", Ref: keyRef2}}}
	if err := s.writeKeys(d); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(kd, "ntp.keys"))
	if err != nil {
		t.Fatal(err)
	}
	if want := "1 SHA256 " + keyPlain + "\n9 AES128 HEX:00ff10aabbccddeeff00112233445566\n"; string(got) != want {
		t.Errorf("the key file is %q", got)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(filepath.Join(kd, "ntp.keys")); fi.Mode().Perm() != 0o400 {
			t.Errorf("the key file's mode is %v", fi.Mode().Perm())
		}
	}
	// A secret with a newline in it: refused, with the message not quoting it.
	bad := fakeSecrets{keyRef1: "abc\n2 MD5 evil"}
	s2 := New(Options{Dir: t.TempDir(), KeyDir: t.TempDir(), Secrets: bad})
	err = s2.writeKeys(State{Keys: []Key{{ID: 1, Type: "SHA256", Ref: keyRef1}}})
	if err == nil || strings.Contains(err.Error(), "evil") {
		t.Errorf("a secret with a newline: %v", err)
	}
	if _, err := os.Stat(filepath.Join(s2.o.KeyDir, "ntp.keys")); err == nil {
		t.Error("a key file was written from a refused secret")
	}
	// A reference the store does not know: refused.
	if err := s.writeKeys(State{Keys: []Key{{ID: 1, Type: "SHA256", Ref: "secret:01J0000000000000000000NONE"}}}); err == nil {
		t.Error("a secret that is not in the store was written")
	}
	// No key: the file goes.
	if err := s.writeKeys(State{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(kd, "ntp.keys")); err == nil {
		t.Error("the key file stays with no key")
	}
}

// What a change of the keys is: a rekey, live, ahead of the sources' reload; the same keys are nothing.
func TestKeyChangeIsARekey(t *testing.T) {
	s := New(Options{Dir: "/x", KeyDir: "/k"})
	k1 := []Key{{ID: 1, Type: "SHA256", Ref: keyRef1}}
	d := State{Run: true, Conf: "c", Sources: "server a key 1\n", Keys: k1}
	running := State{Run: true, Conf: "c", Sources: "server a key 1\n", Keys: k1, Running: true}
	if ops := s.Plan(d, running); len(ops) != 0 {
		t.Errorf("nothing changed: %v", ops)
	}
	b := running
	b.Keys = []Key{{ID: 1, Type: "SHA256", Ref: keyRef2}}
	if ops := s.Plan(d, b); len(ops) != 1 || ops[0].Kind != "rekey" || ops[0].Impact != schema.Live {
		t.Errorf("another secret for the key is a live rekey: %v", ops)
	}
	b.Keys = []Key{{ID: 1, Type: "SHA512", Ref: keyRef1}}
	if ops := s.Plan(d, b); len(ops) != 1 || ops[0].Kind != "rekey" {
		t.Errorf("another type for the key is a rekey: %v", ops)
	}
	b = running
	b.Keys = nil
	b.Sources = "server a\n"
	if ops := s.Plan(d, b); len(ops) != 2 || ops[0].Kind != "rekey" || ops[1].Kind != "reload" {
		t.Errorf("a source that takes the key, with the key: rekey first, then reload: %v", ops)
	}
}

// Apply of a rekey writes the file, runs chronyc rekey, and records the keys the core now holds.
func TestRekeyApply(t *testing.T) {
	dir, kd := t.TempDir(), t.TempDir()
	var runs []string
	s := New(Options{Dir: dir, KeyDir: kd, Secrets: fakeSecrets{keyRef1: keyPlain}, Exec: func(_ context.Context, _ string, args ...string) ([]byte, error) {
		runs = append(runs, strings.Join(args[2:], " "))
		b, _ := os.ReadFile(filepath.Join(kd, "ntp.keys"))
		runs = append(runs, "file:"+strings.TrimSpace(string(b)))
		return nil, nil
	}})
	d := State{Run: true, Keys: []Key{{ID: 4, Type: "SHA256", Ref: keyRef1}}}
	if err := s.Apply(context.Background(), s.Plan(d, State{Run: true, Running: true})); err != nil {
		t.Fatal(err)
	}
	if len(runs) != 2 || runs[0] != "rekey" || runs[1] != "file:4 SHA256 "+keyPlain {
		t.Errorf("chronyc ran as %q", runs)
	}
	a, err := s.Actual(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := a.(State).Keys; len(got) != 1 || got[0] != d.Keys[0] {
		t.Errorf("the keys the core reads back: %+v", got)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "keys.model")); strings.Contains(string(b), keyPlain) {
		t.Error("the secret is in the core's record of the keys")
	}
}

// Status says how each source is authenticated, from the SK row of authdata as chrony 4.8 prints it.
// Controls: a plain source says none, and an NTS row says NTS.
func TestSourceAuthenticationStatus(t *testing.T) {
	const addr = "192.0.2.7"
	authRow := "192.0.2.7,SK,7,3,256,4294967295,0,0,0,0"
	run := func(auth string, rows ...row) map[string]any {
		s := New(Options{Dir: t.TempDir(), Exec: func(_ context.Context, _ string, args ...string) ([]byte, error) {
			switch cmd := strings.Join(args[2:], " "); cmd {
			case "-c -N sources", "-c -n sources":
				return []byte("^,*," + addr + ",2,6,377,5,0.001,0.001,0.002\n"), nil
			case "-c -n sourcestats":
				return []byte(addr + ",8,5,100,0.1,0.2,0.001,0.002\n"), nil
			case "-c -n authdata":
				return []byte(auth + "\n"), nil
			case "-c -n selectdata":
				return []byte("*," + addr + "\n"), nil
			}
			return nil, os.ErrNotExist
		}})
		e := effective(t, rows...)
		m, err := s.statusIn(context.Background(), e.Rows("/system/ntp/client/server")[0], true, &ntpReads{})
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	first := func(m map[string]any) string {
		l, _ := m["authentication"].([]string)
		if len(l) != 1 {
			t.Fatalf("authentication is %v", m["authentication"])
		}
		return l[0]
	}
	keyed := keyedSource(addr, 7, "SHA256", keyRef1)
	if got := first(run(authRow, keyed)); got != "symmetric key 7 (SHA256, 256 bits)" {
		t.Errorf("a keyed source: %q", got)
	}
	plain := row{path: "/system/ntp/client/server", fields: map[string]any{"address": addr}}
	if got := first(run(addr+",none,0,0,0,0,0,0,0,0", plain)); got != "none" {
		t.Errorf("a plain source: %q", got)
	}
	if got := first(run(addr+",NTS,1,15,256,0,0,0,8,100", plain)); got != "NTS" {
		t.Errorf("an NTS source: %q", got)
	}
}

// The writer refuses an AES key of the wrong length for its type, which chronyd would refuse when it
// reads the file, and writes nothing; the right length is the control.
func TestWriteKeysRefusesAWrongAESLength(t *testing.T) {
	for typ, plain := range map[string]string{"AES128": "0123456789abcdef0123", "AES256": "0123456789abcdef"} {
		kd := t.TempDir()
		s := New(Options{Dir: t.TempDir(), KeyDir: kd, Secrets: fakeSecrets{keyRef1: plain}})
		err := s.writeKeys(State{Keys: []Key{{ID: 1, Type: typ, Ref: keyRef1}}})
		if err == nil || strings.Contains(err.Error(), plain) {
			t.Errorf("%s with %d bytes: %v", typ, len(plain), err)
		}
		if _, err := os.Stat(filepath.Join(kd, "ntp.keys")); err == nil {
			t.Errorf("%s: a key file was written", typ)
		}
	}
	s := New(Options{Dir: t.TempDir(), KeyDir: t.TempDir(), Secrets: fakeSecrets{keyRef1: "0123456789abcdef"}})
	if err := s.writeKeys(State{Keys: []Key{{ID: 1, Type: "AES128", Ref: keyRef1}}}); err != nil {
		t.Errorf("control, 16 bytes of AES128: %v", err)
	}
}
