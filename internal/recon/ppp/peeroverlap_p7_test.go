package ppp

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	pschema "flintwall.org/flintwall/internal/schema/ppp"
	"flintwall.org/flintwall/internal/wan"
)

// A peer that names a LAN host's address as its own raises the alarm; an ordinary peer address
// (the control) does not, nor does one on another prefix. The session is kept in both.
func TestAPeerAddressInsideALANRaisesTheAlarm(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, remote string
		alarm        bool
	}{
		{"an ordinary peer (control)", "198.51.100.1", false},
		{"a LAN host's address", "192.0.2.77", true},
		{"the LAN gateway's address", "192.0.2.1", true},
		{"the address just outside the LAN (control)", "192.0.3.1", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := schema.EmptyConfig().Edit()
			pp := schema.NewRow("01HZZZZZZZZZZZZZZZZZZZZ001", "")
			for k, v := range map[string]any{"name": "pppoe-out1", "interface": "eth1", "user": "u"} {
				nv, err := reg.Object(pschema.PPPoEPath).Field(k).Type.Normalize(v)
				if err != nil {
					t.Fatal(err)
				}
				pp = pp.With(k, nv)
			}
			b.Put(pschema.PPPoEPath, pp)
			ad := schema.NewRow("01HZZZZZZZZZZZZZZZZZZZZ002", "")
			for k, v := range map[string]any{"address": "192.0.2.1/24", "interface": "eth2"} {
				nv, err := reg.Object("/ip/address").Field(k).Type.Normalize(v)
				if err != nil {
					t.Fatal(err)
				}
				ad = ad.With(k, nv)
			}
			b.Put("/ip/address", ad)
			cfg := b.Done()
			log := slog.New(slog.DiscardHandler)
			rt := wan.New(reg, log, time.Now)
			s := &Subsystem{o: Options{Log: log}, rt: rt, clients: map[string]*client{}, ctx: context.Background()}
			rec := s.rec.client("01HZZZZZZZZZZZZZZZZZZZZ001", "pppoe-out1")
			rec.Current = &Session{Started: time.Now()}
			rec.Env = map[string]string{"IPLOCAL": "198.51.100.7", "IPREMOTE": c.remote}
			s.clients["01HZZZZZZZZZZZZZZZZZZZZ001"] = &client{spec: Spec{ID: "01HZZZZZZZZZZZZZZZZZZZZ001", Name: "pppoe-out1"}, att: &Attempt{IPCP: "opened"}}
			rt.Add(s)
			rt.Layer(cfg, nil, true)
			got := s.Alerts(context.Background(), nil)
			var overlap int
			for _, a := range got {
				if a.Kind == "wan-overlap:pppoe-out1" {
					overlap++
				}
			}
			if (overlap > 0) != c.alarm {
				t.Errorf("alerts %v, want alarm=%v", got, c.alarm)
			}
			if !c.alarm {
				return
			}
			// A-4003: a layer built for a candidate without the LAN (a dry run, a view) leaves the alarm
			// of the running config; the same config built as the running one (the control) clears it.
			noLAN := cfg.Edit()
			noLAN.Delete("/ip/address", "01HZZZZZZZZZZZZZZZZZZZZ002")
			cand := noLAN.Done()
			for _, running := range []bool{false, true} {
				rt.Layer(cand, nil, running)
				n := 0
				for _, a := range s.Alerts(context.Background(), nil) {
					if a.Kind == "wan-overlap:pppoe-out1" {
						n++
					}
				}
				if (n > 0) == running {
					t.Errorf("after a layer for a config without the LAN, built running=%v: %d overlap alarms", running, n)
				}
			}
		})
	}
}
