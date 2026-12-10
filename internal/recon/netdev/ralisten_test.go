package netdev

import (
	"context"
	"errors"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/state"
)

// A listener whose socket cannot be opened is tried again with a wait that doubles, says so with
// an alarm while an interface wants a router, and clears it when a socket opens. Controls: a socket that
// opens at once raises nothing and waits for nothing; with no interface wanting a router the failure is
// no alarm.
func TestTheAdvertisementListenerTriesAgainAndSaysSo(t *testing.T) {
	for _, c := range []struct {
		name      string
		failures  int
		wanted    bool
		wantWaits []time.Duration
		alarm     bool // while it is failing
	}{
		{"three failed opens", 3, true, []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second}, true},
		{"failing, no interface wants a router", 2, false, []time.Duration{5 * time.Second, 10 * time.Second}, false},
		{"opens at once (control)", 0, true, nil, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			k := &Kernel{}
			if c.wanted {
				k.ra.want(map[string]bool{"wan1": true})
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var waits []time.Duration
			var seenAlarm, up bool
			var changes []string
			send := func(ch state.Change) { changes = append(changes, ch.What) }
			serve := func(ctx context.Context, _ func(state.Change), upFn func()) error {
				if len(waits) < c.failures {
					return errors.New("setting the receive time-out: bad file descriptor")
				}
				if len(c.wantWaits) > 0 && len(k.ra.listenAlerts()) > 0 != c.alarm {
					t.Errorf("before the socket opened the alarm was %v, want %v", len(k.ra.listenAlerts()) > 0, c.alarm)
				}
				upFn()
				up = true
				cancel()
				return nil
			}
			wait := func(_ context.Context, d time.Duration) bool {
				waits = append(waits, d)
				if len(k.ra.listenAlerts()) > 0 {
					seenAlarm = true
				}
				return true
			}
			k.keepListening(ctx, send, wait, serve)
			if !up {
				t.Fatal("the listener never opened")
			}
			if len(waits) != len(c.wantWaits) {
				t.Fatalf("waits %v, want %v", waits, c.wantWaits)
			}
			for i := range waits {
				if waits[i] != c.wantWaits[i] {
					t.Errorf("waits %v, want %v", waits, c.wantWaits)
				}
			}
			if seenAlarm != c.alarm {
				t.Errorf("alarm while failing %v, want %v", seenAlarm, c.alarm)
			}
			if len(k.ra.listenAlerts()) != 0 || k.ra.listenReason() != "" {
				t.Errorf("the alarm stays after the socket opened: %v", k.ra.listenAlerts())
			}
			if c.failures > 0 && len(changes) != 2 {
				t.Errorf("changes %v: want one when it failed (said once) and one when it was back", changes)
			}
		})
	}
}

// The wait stops with the context, and tops out.
func TestTheAdvertisementListenerWaitIsBounded(t *testing.T) {
	k := &Kernel{}
	ctx, cancel := context.WithCancel(context.Background())
	var waits []time.Duration
	k.keepListening(ctx, func(state.Change) {}, func(_ context.Context, d time.Duration) bool {
		waits = append(waits, d)
		if len(waits) == 12 {
			cancel()
			return false
		}
		return true
	}, func(context.Context, func(state.Change), func()) error { return errors.New("no") })
	if waits[len(waits)-1] != raListenBackoffMax || waits[len(waits)-2] != raListenBackoffMax {
		t.Errorf("waits %v do not top out at %v", waits, raListenBackoffMax)
	}
}
