package ppp

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema/all"
	pschema "flintwall.org/flintwall/internal/schema/ppp"
	"flintwall.org/flintwall/internal/wan"
)

// Mru is "the MRU negotiated", so it is left out while LCP is not open rather than sent as
// 0, which a client would show as an MRU of none. The control is the same client with LCP open, which
// says what was negotiated, and 1500 when the peer asked for none.
func TestTheMRUIsLeftOutUntilLCPIsOpen(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.DiscardHandler)
	for _, c := range []struct {
		lcp  string
		ours int
		want any
	}{
		{"", 0, nil},
		{"req-sent", 1492, nil},
		{"opened", 1492, 1492},
		{"opened", 0, 1500},
	} {
		s := &Subsystem{o: Options{Log: log}, rt: wan.New(reg, log, time.Now), clients: map[string]*client{}, ctx: context.Background()}
		s.clients["01HZZZZZZZZZZZZZZZZZZZZ001"] = &client{spec: Spec{ID: "01HZZZZZZZZZZZZZZZZZZZZ001", Name: "pppoe-out1"}, att: &Attempt{LCP: c.lcp, OurMRU: c.ours}}
		got, ok := s.status("01HZZZZZZZZZZZZZZZZZZZZ001", "pppoe-out1", true, pschema.PPPoEPath)["mru"]
		if (c.want == nil) == ok || ok && got != c.want {
			t.Errorf("LCP %q, our MRU %d: mru %v (present %v), want %v", c.lcp, c.ours, got, ok, c.want)
		}
	}
}
