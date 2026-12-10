//go:build linux

package netdev

import (
	"context"
	"errors"
	"time"

	"flintwall.org/flintwall/internal/iphone"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
)

// pairIPhone is the tether row's pair action (A-3305): it makes the pairing an iPhone needs before it
// carries traffic. The owner unlocks the phone and taps Trust when it asks. It answers with what
// happened, and an error for a pairing that did not happen, so the CLI says so.
func (s *Links) pairIPhone(ctx context.Context, row schema.EffRow) (map[string]any, error) {
	act, err := s.Actual(ctx)
	if err != nil {
		return nil, err
	}
	a := act.(*LinksActual)
	a.claim(tetherRowSpecs(row.Effective()))
	n, ok := a.Tethers[row.ID]
	l := a.Links[n]
	if !ok {
		return nil, recon.Refused("E-NET-4", "no USB network device plugged in matches this row: plug the iPhone in, with Personal Hotspot on, and run this again")
	}
	if !isIPhone(l.USB) {
		return nil, recon.Refused("E-NET-5", "the device this row has is not an iPhone, so there is nothing to pair")
	}
	ph := iphone.Phone{Port: l.USB.Port, Serial: l.USB.Serial, Bus: l.USB.Bus, Dev: l.USB.Dev}
	// Waiting for the Trust tap can take most of a minute; the caller's time is bounded.
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	r := s.k.iphone.Pair(ctx, ph)
	out := map[string]any{"result": string(r.State), "message": r.Message}
	if r.State != iphone.Paired {
		return out, errors.New(r.Message)
	}
	return out, nil
}

// iphoneStatus adds an iPhone's pairing to its tether row's status: what is known, in plain words, and
// that nothing is paired when the image can't.
func (k *Kernel) iphoneStatus(out map[string]any, l LinkInfo, enabled bool) {
	if !isIPhone(l.USB) || k.iphone == nil {
		return
	}
	r, ok := k.iphone.Last(iphone.Phone{Port: l.USB.Port, Serial: l.USB.Serial, Bus: l.USB.Bus, Dev: l.USB.Dev})
	state, msg := iphonePairing(l, r, ok, k.iphone.Host.Installed())
	out["iphone-pairing"], out["iphone-message"] = state, msg
}

// iphoneTargets is the iPhones the tether rows have now, and whether each has a carrier, or the
// error of a read of the links that failed.
func (k *Kernel) iphoneTargets() ([]iphone.Target, error) {
	k.tetherMu.Lock()
	rows := append([]LinkSpec(nil), k.tetherRows...)
	k.tetherMu.Unlock()
	if len(rows) == 0 {
		return nil, nil
	}
	links, err := readLinks()
	if err != nil {
		return nil, err
	}
	for n, l := range links {
		if l.Kind == "ethernet" {
			if u := readUSB(n); u != nil {
				l.USB = u
				links[n] = l
			}
		}
	}
	claims, _ := claimTethers(tetherSpecs(rows), links)
	var out []iphone.Target
	for _, name := range claims {
		if l := links[name]; isIPhone(l.USB) {
			out = append(out, iphone.Target{Phone: iphone.Phone{Port: l.USB.Port, Serial: l.USB.Serial, Bus: l.USB.Bus, Dev: l.USB.Dev}, Carrier: l.Carrier})
		}
	}
	return out, nil
}
