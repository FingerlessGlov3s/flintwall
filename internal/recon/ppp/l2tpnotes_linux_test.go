//go:build linux

package ppp

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/wan"
)

type notingDialer struct{ notes map[string]string }

func (d notingDialer) Dial(_ context.Context, _ *Spec, note func(k, v string)) ([]string, []*os.File, func(string), error) {
	for k, v := range d.notes {
		note(k, v)
	}
	return nil, nil, nil, errors.New("stop here")
}

// What an L2TP server's control messages said (its Host Name and Vendor Name, the text of its
// StopCCN) reaches the kept notes, so the status and the history, as escapes. The control channel is not
// authenticated. Controls: a plain name is kept as it is.
func TestAnL2TPServersTextIsKeptAsEscapes(t *testing.T) {
	dir, err := store.OpenDir(filepath.Join(t.TempDir(), "ppp"))
	if err != nil {
		t.Fatal(err)
	}
	notes := map[string]string{
		"peer-host-name":     "lns\x1b[2J\nnext",
		"peer-vendor-name":   "vendor\x00x",
		"last-error-message": "bye\r\x1b]0;title\x07",
		"last-result-code":   "StopCCN from the server: General request to clear control connection",
		"tunnel-state":       "up",
	}
	s := &Subsystem{
		o: Options{RunDir: t.TempDir(), Pppd: "pppd", Secrets: fakeSecrets{pw: []byte("pw")}, Log: slog.New(slog.DiscardHandler),
			Dialers: map[string]Dialer{KindL2TP: notingDialer{notes}}},
		os: startFailOS{err: errors.New("no pppd")}, rt: &wan.Runtime{}, dir: dir, topic: "ppp-client", clients: map[string]*client{},
	}
	c := &client{spec: Spec{ID: "c1", Name: "wan-l2tp", Kind: KindL2TP, PasswordRef: "secret/c1"}}
	s.dial(context.Background(), c)
	if len(c.notes) == 0 {
		t.Fatal("the dialer's notes were not kept")
	}
	for _, k := range []string{"peer-host-name", "peer-vendor-name", "last-error-message"} {
		for _, b := range []byte(c.notes[k]) {
			if b < 0x20 || b == 0x7f {
				t.Errorf("%s holds control byte %#x: %q", k, b, c.notes[k])
			}
		}
	}
	if !strings.Contains(c.notes["peer-host-name"], `lns\x1b[2J`) {
		t.Errorf("the host name lost its text: %q", c.notes["peer-host-name"])
	}
	if c.notes["last-result-code"] != notes["last-result-code"] || c.notes["tunnel-state"] != "up" {
		t.Errorf("a plain note was changed: %q %q", c.notes["last-result-code"], c.notes["tunnel-state"])
	}
}
