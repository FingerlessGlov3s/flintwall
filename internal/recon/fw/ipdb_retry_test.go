package fw

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// unreachable is the dial error the real box's first check got before its routes were in, on either family:
// the name server over UDP, or the provider over TCP.
func unreachable(netw, addr string) error {
	return &net.OpError{Op: "dial", Net: netw, Addr: &net.UDPAddr{IP: net.ParseIP(addr), Port: 53}, Err: os.NewSyscallError("connect", syscall.ENETUNREACH)}
}

func TestNotReadyKnowsNoRouteFromARealFailure(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"IPv4 network unreachable", unreachable("udp", "192.0.2.53"), true},
		{"IPv6 network unreachable", unreachable("udp6", "2001:db8::53"), true},
		{"IPv6 host unreachable", &net.OpError{Op: "dial", Net: "tcp6", Err: os.NewSyscallError("connect", syscall.EHOSTUNREACH)}, true},
		{"the name server not reached", &net.DNSError{Err: "dial udp 192.0.2.53:53: connect: network is unreachable", Name: "download.example"}, true},
		{"the name server timed out", &net.DNSError{Err: "i/o timeout", Name: "download.example", IsTimeout: true}, true},
		{"every edition unreachable", editionErrors{fmt.Errorf("a: %w", unreachable("udp", "192.0.2.53")), fmt.Errorf("b: %w", unreachable("tcp6", "2001:db8::1"))}, true},
		// Controls: real failures stay alarms.
		{"a refused key", errors.New("the server said 401 Unauthorized"), false},
		{"no such name", &net.DNSError{Err: "no such host", Name: "download.example", IsNotFound: true}, false},
		{"connection refused", &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}, false},
		{"one edition unreachable, one refused", editionErrors{fmt.Errorf("a: %w", unreachable("udp", "192.0.2.53")), errors.New("b: the server said 401 Unauthorized")}, false},
		{"nothing", nil, false},
	}
	for _, c := range cases {
		if got := notReady(c.err); got != c.want {
			t.Errorf("%s: notReady %v, want %v", c.name, got, c.want)
		}
	}
}

func TestRetryAfter(t *testing.T) {
	for _, c := range []struct {
		n     int
		every time.Duration
		want  time.Duration
	}{
		{1, 12 * time.Hour, 30 * time.Second},
		{2, 12 * time.Hour, time.Minute},
		{4, 12 * time.Hour, 4 * time.Minute},
		{20, 12 * time.Hour, time.Hour},
		{20, 0, time.Hour},
		{20, time.Hour, time.Hour},
	} {
		if got := retryAfter(c.n, c.every); got != c.want {
			t.Errorf("failure %d, interval %s: %s, want %s", c.n, c.every, got, c.want)
		}
	}
}

// A-5531: the boot's first check ran before the routes were in and its alarm stood until
// an update by hand. Now a check that finds no route in the first minutes is tried again soon, with no alarm,
// and the retry that works leaves nothing; a refused key at the start is still an alarm at once (the
// control), and so is no route after the grace, which the retry clears once it works. IPv4 and IPv6 errors.
func TestABootCheckBeforeTheRoutesIsRetried(t *testing.T) {
	o := portMapObject(fwschema.DBPath)
	row := schema.NewRow(schema.SingletonID, "")
	for k, v := range map[string]any{"provider": "maxmind", "account-id": "123456", "asn-edition": "none"} {
		val, err := o.Field(k).Type.Normalize(v)
		if err != nil {
			t.Fatalf("%s=%v: %v", k, v, err)
		}
		row = row.With(k, val)
	}
	b := schema.EmptyConfig().Edit()
	b.Put(fwschema.DBPath, row)
	cfg := b.Done()

	type rig struct {
		d     *ipdb
		mu    sync.Mutex
		now   time.Time
		next  []error
		calls int
	}
	newRig := func(t *testing.T, errs ...error) *rig {
		r := &rig{now: time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC), next: errs}
		r.d = newIPDB(Options{Now: func() time.Time { r.mu.Lock(); defer r.mu.Unlock(); return r.now }, DBDir: t.TempDir()}, nil)
		r.d.updateFn = func(context.Context, *schema.Config, bool) error {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.calls++
			if len(r.next) == 0 {
				return nil
			}
			e := r.next[0]
			r.next = r.next[1:]
			return e
		}
		return r
	}
	// tick is one second of the firewall's loop at the time given, waiting for a check it starts to end.
	tick := func(t *testing.T, r *rig, at time.Duration) {
		t.Helper()
		r.mu.Lock()
		r.now = time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC).Add(at)
		r.mu.Unlock()
		r.d.Refresh(context.Background(), cfg, func() {})
		for i := 0; i < 500; i++ {
			r.d.mu.Lock()
			busy := r.d.busy
			r.d.mu.Unlock()
			if !busy {
				return
			}
			time.Sleep(2 * time.Millisecond)
		}
		t.Fatal("the check never ended")
	}
	failed := func(r *rig) bool {
		for _, a := range r.d.Alerts() {
			if a.Kind == "ip-database-failed" {
				return true
			}
		}
		return false
	}
	lastErr := func(r *rig) string { s, _ := r.d.Status(cfg)["last-error"].(string); return s }

	for _, fam := range []struct{ name, netw, addr string }{{"IPv4", "udp", "192.0.2.53"}, {"IPv6", "udp6", "2001:db8::53"}} {
		t.Run(fam.name+": no route at the start is retried with no alarm", func(t *testing.T) {
			r := newRig(t, unreachable(fam.netw, fam.addr), unreachable(fam.netw, fam.addr))
			tick(t, r, 0)
			if r.calls != 1 || failed(r) {
				t.Fatalf("calls %d, alarm %v", r.calls, failed(r))
			}
			if got := lastErr(r); !strings.Contains(got, "network is unreachable") || !strings.Contains(got, "no route yet") {
				t.Errorf("last-error %q does not say it", got)
			}
			if nc, _ := r.d.Status(cfg)["next-check"].(string); nc != "2026-12-07T09:00:30Z" {
				t.Errorf("next-check %q, want 30 s on", nc)
			}
			tick(t, r, 10*time.Second)
			if r.calls != 1 {
				t.Errorf("tried again before its time: %d", r.calls)
			}
			tick(t, r, 30*time.Second) // second failure: still within the grace
			tick(t, r, 89*time.Second)
			if r.calls != 2 || failed(r) {
				t.Fatalf("calls %d, alarm %v", r.calls, failed(r))
			}
			tick(t, r, 90*time.Second) // 30 s, then 60 s: the routes are in now
			if r.calls != 3 || failed(r) || lastErr(r) != "" {
				t.Errorf("after the check that worked: calls %d, alarm %v, last-error %q", r.calls, failed(r), lastErr(r))
			}
			if nc, _ := r.d.Status(cfg)["next-check"].(string); nc != "2026-12-07T21:01:30Z" {
				t.Errorf("next-check %q, want check-interval on", nc)
			}
		})
	}
	t.Run("control: a refused key at the start is an alarm at once, and the retry clears it", func(t *testing.T) {
		refused := errors.New("GeoLite2-Country: the server said 401 Unauthorized")
		r := newRig(t, refused, nil, refused)
		tick(t, r, 0)
		if !failed(r) || !strings.Contains(lastErr(r), "401") {
			t.Fatalf("a refused key: alarm %v, last-error %q", failed(r), lastErr(r))
		}
		tick(t, r, 30*time.Second)
		if r.calls != 2 || failed(r) || lastErr(r) != "" {
			t.Errorf("the retry that worked: calls %d, alarm %v, last-error %q", r.calls, failed(r), lastErr(r))
		}
		// A failure after one that worked starts the count again: tried again 30 s on, not later.
		tick(t, r, 12*time.Hour+30*time.Second)
		if nc, _ := r.d.Status(cfg)["next-check"].(string); r.calls != 3 || nc != "2026-12-07T21:01:00Z" {
			t.Errorf("a new failure after a success: calls %d, next-check %q", r.calls, nc)
		}
	})
	t.Run("control: no route after the grace is an alarm, cleared by the retry", func(t *testing.T) {
		r := newRig(t, unreachable("udp6", "2001:db8::53"))
		tick(t, r, startGrace+time.Second)
		if !failed(r) {
			t.Fatal("no route long after the start raised no alarm")
		}
		tick(t, r, startGrace+31*time.Second)
		if failed(r) {
			t.Error("the alarm stayed after the retry worked")
		}
	})
	t.Run("too many requests waits the interval", func(t *testing.T) {
		r := newRig(t, errors.New("GeoLite2-Country: the server said 429 Too Many Requests"))
		tick(t, r, 0)
		tick(t, r, time.Hour)
		if r.calls != 1 || !failed(r) {
			t.Errorf("a 429 was asked again within the interval: calls %d", r.calls)
		}
	})
}
