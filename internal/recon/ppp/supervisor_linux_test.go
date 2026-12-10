//go:build linux

package ppp

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/wan"
)

type fakeDialer struct {
	files     []*os.File
	cleanedUp *string
}

func (d *fakeDialer) Dial(_ context.Context, _ *Spec, _ func(k, v string)) ([]string, []*os.File, func(string), error) {
	r, w, err := os.Pipe() // stands for the PPPoL2TP socket
	if err != nil {
		return nil, nil, nil, err
	}
	w.Close()
	d.files = []*os.File{r}
	return []string{"plugin", "pppol2tp.so"}, d.files, func(why string) { d.cleanedUp = &why }, nil
}

type fakeSecrets struct {
	pw  []byte
	err error
}

func (f fakeSecrets) Get(string) ([]byte, error) { return f.pw, f.err }

func openFDs(t *testing.T) int {
	t.Helper()
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skip("no /proc")
	}
	return len(ents)
}

func dialOnce(t *testing.T, sec fakeSecrets, startErr error) (*fakeDialer, bool) {
	t.Helper()
	dir, err := store.OpenDir(filepath.Join(t.TempDir(), "ppp"))
	if err != nil {
		t.Fatal(err)
	}
	d := &fakeDialer{}
	s := &Subsystem{
		o:       Options{RunDir: t.TempDir(), Pppd: "pppd", Secrets: sec, Log: slog.New(slog.DiscardHandler), Dialers: map[string]Dialer{KindL2TP: d}},
		os:      startFailOS{err: startErr},
		rt:      &wan.Runtime{},
		dir:     dir,
		topic:   "ppp-client",
		clients: map[string]*client{},
	}
	c := &client{spec: Spec{ID: "c1", Name: "wan-l2tp", Kind: KindL2TP, PasswordRef: "secret/c1"}}
	return d, s.dial(context.Background(), c)
}

// startFailOS is an OS whose Start fails (or, with no error, hands back a pid), and whose other
// methods are not reached by dial's early exits.
type startFailOS struct {
	OS
	err error
}

func (o startFailOS) Start(string, []string, []byte, []*os.File) (int, func() int, error) {
	return 0, nil, o.err
}

func TestDialClosesTunnelFilesWhenPasswordUnreadable(t *testing.T) {
	// Positive control: the existing early exit (pppd won't start) closes the files.
	before := openFDs(t)
	d, ok := dialOnce(t, fakeSecrets{pw: []byte("pw")}, errors.New("no pppd"))
	if ok || d.cleanedUp == nil {
		t.Fatalf("control: dial ok=%v cleanup=%v", ok, d.cleanedUp)
	}
	if got := openFDs(t); got != before {
		t.Fatalf("control: fds %d -> %d", before, got)
	}

	before = openFDs(t)
	d, ok = dialOnce(t, fakeSecrets{err: errors.New("not found")}, nil)
	if ok {
		t.Fatal("dial succeeded with an unreadable password")
	}
	if d.cleanedUp == nil {
		t.Fatal("the dialer's cleanup wasn't called")
	}
	if got := openFDs(t); got != before {
		t.Fatalf("the tunnel socket leaked: fds %d -> %d", before, got)
	}
}
