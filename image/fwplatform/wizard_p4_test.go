package main

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func p4Wizard(script string, ports []Port, hashed *[]string) (*Wizard, *bytes.Buffer) {
	var out bytes.Buffer
	return &Wizard{
		In: bufio.NewReader(strings.NewReader(script)), Out: &out,
		Disks:    func() []DiskInfo { return []DiskInfo{{Dev: "/dev/sda", Bytes: 32 << 30}} },
		MinBytes: 8 << 30,
		Ports:    func() []Port { return ports },
		Blink:    func(string) {}, HidePass: func(bool) {},
		HashPass: func(p string) (string, error) {
			if hashed != nil {
				*hashed = append(*hashed, p)
			}
			return goodHash, nil
		},
	}, &out
}

// The password is hashed as typed, spaces at its ends included, as the login reads it. The
// control: an ordinary answer is still trimmed.
func TestWizardKeepsTheSpacesOfAPassword(t *testing.T) {
	var hashed []string
	w, out := p4Wizard("  /dev/sda  \nnone\n\nnone\n\n\n  pass phrase \n  pass phrase \nnone\nERASE\n", nil, &hashed)
	a, yes, err := w.Run()
	if err != nil || !yes {
		t.Fatalf("yes=%v err=%v\n%s", yes, err, out)
	}
	if len(hashed) != 1 || hashed[0] != "  pass phrase " {
		t.Errorf("hashed %q, want the password as typed", hashed)
	}
	if strings.Join(a.Disks, " ") != "/dev/sda" {
		t.Errorf("control: an answer isn't trimmed: %v", a.Disks)
	}
	// Two spellings that differ only in the spaces don't match
	w, out = p4Wizard("/dev/sda\nnone\n\nnone\n\n\nsecret \nsecret\nsecret\nsecret\nnone\nERASE\n", nil, &hashed)
	if _, yes, err := w.Run(); err != nil || !yes {
		t.Fatalf("yes=%v err=%v\n%s", yes, err, out)
	}
	if !strings.Contains(out.String(), "They don't match") {
		t.Errorf("a trailing space is part of the password:\n%s", out)
	}
}

// A port that can't be recorded, and an address that leaves none, are refused where they
// are asked, and the wizard goes on with the other answers kept. Controls: the good port and an
// automatic IPv6 are taken.
func TestWizardChecksAnswersWhereTheyAreAsked(t *testing.T) {
	ports := []Port{
		{Name: "eth0", MAC: ""},
		{Name: "eth1", MAC: "02:00:00:00:00:01"},
		{Name: "eth2", MAC: "02:00:00:00:00:01"},
	}
	w, out := p4Wizard("/dev/sda\nnone\n\neth0\neth1\nnone\nnone\nauto\nnone\nsecret\nsecret\nnone\nERASE\n", ports, nil)
	a, yes, err := w.Run()
	if err != nil || !yes {
		t.Fatalf("yes=%v err=%v\n%s", yes, err, out)
	}
	for _, want := range []string{
		"eth0 has no 6-byte hardware address",
		"eth1 has the same hardware address as eth2",
		"IPv4 is none, so IPv6 can't be none too",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	if a.MgmtPort != "mac:02:00:00:00:00:01" || a.MgmtIPv4 != "none" || a.MgmtIPv6 != "auto" {
		t.Errorf("%+v", a)
	}
}

// The console that lost the lock is offered the wizard again when the other stops, whether
// it released the lock or was killed. The control: a holder that is alive keeps the lock.
func TestTheWaitingConsoleIsFreedWhenTheHolderStops(t *testing.T) {
	old := procRoot
	procRoot = t.TempDir() // this process is here, 4242 is not
	defer func() { procRoot = old }()
	if err := os.Mkdir(filepath.Join(procRoot, strconv.Itoa(os.Getpid())), 0o755); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "wizard.lock")
	release, held, err := takeWizardLock(dir)
	if err != nil || !held {
		t.Fatalf("held=%v err=%v", held, err)
	}
	if _, held, err := takeWizardLock(dir); err != nil || held {
		t.Fatalf("a second console took the lock: held=%v err=%v", held, err)
	}
	waited := func() chan struct{} {
		c := make(chan struct{})
		go func() { waitWizardLock(dir, 10*time.Millisecond); close(c) }()
		return c
	}
	// the holder is this process, alive: the wait goes on
	c := waited()
	select {
	case <-c:
		t.Fatal("control: the wait ended while the holder was alive")
	case <-time.After(200 * time.Millisecond):
	}
	release()
	select {
	case <-c:
	case <-time.After(2 * time.Second):
		t.Fatal("the wait didn't end when the lock was released")
	}
	// a holder killed without releasing: its process is gone
	dir2 := filepath.Join(t.TempDir(), "wizard.lock")
	if err := os.Mkdir(dir2, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir2, "pid"), []byte("4242"), 0o644); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { waitWizardLock(dir2, 10*time.Millisecond); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the wait didn't end for a holder that is gone")
	}
	if _, err := os.Stat(dir2); err == nil {
		t.Error("the dead holder's lock was left in place")
	}
}

// A-3052: the wizard asks for the boot menu's wait and takes -1 (a key, for ever), and asks again for a number
// the core would refuse. The default, an empty answer, is 5.
func TestWizardTakesMinusOneForTheBootMenuWait(t *testing.T) {
	for _, c := range []struct {
		typed string
		want  int
		asked int
	}{{"-1", -1, 1}, {"601\n-2\nsoon\n-1", -1, 4}, {"600", 600, 1}, {"0", 0, 1}, {"", 5, 1}} {
		w, out := p4Wizard("/dev/sda\nnone\n"+c.typed+"\nnone\n\n\nsecret\nsecret\nnone\nERASE\n", nil, nil)
		a, yes, err := w.Run()
		if err != nil || !yes {
			t.Fatalf("%q: yes=%v err=%v\n%s", c.typed, yes, err, out)
		}
		if a.BootMenuTimeout != c.want {
			t.Errorf("%q: the wait is %d, want %d", c.typed, a.BootMenuTimeout, c.want)
		}
		if n := strings.Count(out.String(), "Boot menu wait"); n != c.asked {
			t.Errorf("%q: asked %d times, want %d", c.typed, n, c.asked)
		}
	}
}
