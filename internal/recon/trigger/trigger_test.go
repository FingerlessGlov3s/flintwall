package trigger_test

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/recon/fake"
	rtrig "flintwall.org/flintwall/internal/recon/trigger"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
	tr "flintwall.org/flintwall/internal/trigger"
)

type F = testbox.F

type hook struct {
	mu   sync.Mutex
	reqs []*http.Request
	body []string
}

func (h *hook) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	h.mu.Lock()
	h.reqs = append(h.reqs, r)
	h.body = append(h.body, string(b))
	h.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func (h *hook) n() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.reqs)
}

func setup(t *testing.T) (*testbox.Box, *rtrig.Subsystem, *time.Time, map[string]string) {
	t.Helper()
	return setupStandby(t, nil)
}

// setupStandby is setup with the box's HA role given: Standby true is a standby, nil an active box.
func setupStandby(t *testing.T, standby func() bool) (*testbox.Box, *rtrig.Subsystem, *time.Time, map[string]string) {
	t.Helper()
	// The fake tunnel stands in for the real objects a trigger can hold.
	system.HoldPaths = append(system.HoldPaths, fake.Tunnel.Path)
	t.Cleanup(func() { system.HoldPaths = system.HoldPaths[:len(system.HoldPaths)-1] })
	now := time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)
	var box *testbox.Box
	var events []string
	sub, err := rtrig.New(rtrig.Options{Dir: t.TempDir(), Sender: tr.InProcess{}, Standby: standby, Now: func() time.Time { return now },
		Core:       func() rtrig.Core { return box.Engine },
		AddonEvent: func(trigger, action, event string) { events = append(events, trigger+": "+event) }})
	if err != nil {
		t.Fatal(err)
	}
	box = testbox.NewWith(t, testbox.With{Objects: system.TriggerObjects, Subsystems: []recon.Subsystem{sub}})
	a := box.Session("alice")
	ids := box.Base(a)
	c := box.Candidate(a)
	ids["lte0"] = box.Add(a, c, fake.Link.Path, F{"name": "lte0"})
	box.MustApply(a, c)
	return box, sub, &now, ids
}

// A trigger holds a tunnel disabled while a link is down, and lets go when it returns: the hold is
// an overlay, the config still says enabled, and the webhook goes out signed on each change.
func TestHoldAndWebhook(t *testing.T) {
	b, sub, now, ids := setup(t)
	h := &hook{}
	srv := httptest.NewServer(h)
	defer srv.Close()
	a := b.Session("alice")
	c := b.Candidate(a)
	tid := b.Add(a, c, system.TriggerPath, F{"name": "lte-down", "clear-after": "0s", "boot-grace": "0s"})
	b.Add(a, c, system.TriggerConditionPath, F{"trigger": tid, "object": "/test/link/lte0", "field": "running", "state": "no"})
	b.Add(a, c, system.TriggerActionPath, F{"trigger": tid, "when": "while-active", "type": "disable", "object": "/test/tunnel/tun0"})
	hookID := b.Add(a, c, system.TriggerActionPath, F{"trigger": tid, "when": "on-activate", "type": "webhook", "url": srv.URL + "/fw",
		"allow-http": true, "allow-local": true, "hmac-secret": "not-a-real-hmac-key", "body": `{"text":"{trigger} is {state}"}`})
	b.Add(a, c, system.TriggerActionPath, F{"trigger": tid, "when": "on-clear", "type": "addon-event", "event": "lte back"})
	b.MustApply(a, c)
	ctx := context.Background()

	// The link is up: clear, the tunnel runs, nothing sent. The control for what follows.
	sub.Step(ctx)
	sub.SendDue(ctx)
	if _, ok := b.Kernel.Object("tunnel/tun0"); !ok || h.n() != 0 {
		t.Fatalf("with lte0 up: tunnel %v, %d webhooks", ok, h.n())
	}

	// The link goes: active, the tunnel is held disabled, the webhook goes out signed.
	if err := b.Kernel.Do("delete", "link/lte0", nil); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(time.Second)
	sub.Step(ctx)
	sub.SendDue(ctx)
	if _, ok := b.Kernel.Object("tunnel/tun0"); ok {
		t.Fatal("the tunnel wasn't held disabled")
	}
	_, cfg := b.Engine.Running()
	if r, _ := cfg.Row(fake.Tunnel.Path, ids["tun0"]); r.Get("disabled").Bool() {
		t.Fatal("the hold went into config")
	}
	if h.n() != 1 {
		t.Fatalf("%d webhooks, want 1", h.n())
	}
	r := h.reqs[0]
	if err := tr.Verify([]byte("not-a-real-hmac-key"), r.Header.Get(tr.HeaderTimestamp), r.Header.Get(tr.HeaderSignature), h.body[0], *now, time.Minute); err != nil {
		t.Fatalf("signature: %v", err)
	}
	if h.body[0] != `{"text":"lte-down is active"}` || r.Header.Get(tr.HeaderDelivery) == "" {
		t.Fatalf("body %q, delivery %q", h.body[0], r.Header.Get(tr.HeaderDelivery))
	}
	st, err := b.Engine.RowStatus(ctx, a, system.TriggerPath, "lte-down")
	if err != nil || st["state"] != "active" || !strings.Contains(st["objects-held"].(string), "disabled") {
		t.Fatalf("status: %v %v", st, err)
	}
	as, _ := b.Engine.RowStatus(ctx, a, system.TriggerActionPath, hookID)
	if !strings.Contains(as["last-result"].(string), "HTTP 204") {
		t.Fatalf("action status: %v", as)
	}

	// The operator can still edit the held field: the edit goes to config, and the hold stays.
	c = b.Candidate(a)
	b.Set(a, c, fake.Tunnel.Path, "tun0", F{"disabled": true})
	if rep := b.Commit(a, c); rep.Status != commit.StatusApplied {
		t.Fatalf("an edit of a held field: %s %v", rep.Status, rep.Problems)
	}
	c = b.Candidate(a)
	b.Set(a, c, fake.Tunnel.Path, "tun0", F{"disabled": false})
	b.MustApply(a, c)
	if _, ok := b.Kernel.Object("tunnel/tun0"); ok {
		t.Fatal("the operator's edit undid the hold")
	}

	// The link returns: clear, the tunnel back, the addon told, no second webhook.
	if err := b.Kernel.Do("create", "link/lte0", map[string]string{"mtu": "1500"}); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(time.Second)
	sub.Step(ctx)
	sub.SendDue(ctx)
	if _, ok := b.Kernel.Object("tunnel/tun0"); !ok {
		t.Fatal("the tunnel didn't come back on clear")
	}
	if h.n() != 1 {
		t.Fatalf("%d webhooks after clear, want 1", h.n())
	}
}

// Within boot-grace a trigger is unknown and changes nothing: a hold from before a restart stays,
// beside the control of the same trigger after it.
func TestBootGraceHoldsNothing(t *testing.T) {
	b, sub, now, _ := setup(t)
	a := b.Session("alice")
	c := b.Candidate(a)
	tid := b.Add(a, c, system.TriggerPath, F{"name": "g", "boot-grace": "60s", "clear-after": "0s"})
	b.Add(a, c, system.TriggerConditionPath, F{"trigger": tid, "object": "/test/link/lte0", "field": "running", "state": "yes"})
	b.Add(a, c, system.TriggerActionPath, F{"trigger": tid, "when": "while-active", "type": "disable", "object": "/test/tunnel/tun0"})
	b.MustApply(a, c)
	ctx := context.Background()
	// What the trigger held before the control plane restarted, still in the managed layer.
	if _, err := b.Engine.ManagedWrite(ctx, commit.Actor{User: "trigger:g", Via: "trigger", Owner: "trigger:g"}, fake.Tunnel.Path, "tun0", map[string]any{"disabled": true}); err != nil {
		t.Fatal(err)
	}
	sub.Step(ctx)
	if _, ok := b.Kernel.Object("tunnel/tun0"); ok {
		t.Fatal("a trigger let go of its hold within boot-grace")
	}
	*now = now.Add(2 * time.Minute)
	sub.Step(ctx)
	if _, ok := b.Kernel.Object("tunnel/tun0"); ok {
		t.Fatal("after boot-grace the hold, still true, went")
	}
	// Disabling the trigger ends its claim, and the tunnel returns to its config.
	c = b.Candidate(a)
	b.Set(a, c, system.TriggerPath, "g", F{"disabled": true})
	b.MustApply(a, c)
	if _, ok := b.Kernel.Object("tunnel/tun0"); !ok {
		t.Fatal("a disabled trigger still holds the tunnel")
	}
}

// A webhook whose auth or HMAC secret can't be read is not sent at all, unauthenticated or unsigned:
// it stays queued, says why, and goes out signed once the secret reads again.
func TestUnreadableSecretIsNotSent(t *testing.T) {
	for _, mode := range []string{"auth", "hmac-secret"} {
		t.Run(mode, func(t *testing.T) {
			b, sub, now, _ := setup(t)
			h := &hook{}
			srv := httptest.NewServer(h)
			defer srv.Close()
			a := b.Session("alice")
			c := b.Candidate(a)
			tid := b.Add(a, c, system.TriggerPath, F{"name": "s", "clear-after": "0s", "boot-grace": "0s"})
			b.Add(a, c, system.TriggerConditionPath, F{"trigger": tid, "object": "/test/link/lte0", "field": "running", "state": "no"})
			hookID := b.Add(a, c, system.TriggerActionPath, F{"trigger": tid, "when": "on-activate", "type": "webhook", "url": srv.URL + "/fw",
				"allow-http": true, "allow-local": true, "retry-for": "24h", mode: "Bearer not-a-real-token"})
			b.MustApply(a, c)
			ctx := context.Background()
			sub.Step(ctx)
			if err := b.Kernel.Do("delete", "link/lte0", nil); err != nil {
				t.Fatal(err)
			}
			*now = now.Add(time.Second)
			sub.Step(ctx) // queues the delivery

			// The secret store can't be read.
			dir := filepath.Join(b.Dir, "secrets")
			if err := os.Rename(dir, dir+".off"); err != nil {
				t.Fatal(err)
			}
			sub.SendDue(ctx)
			if h.n() != 0 {
				t.Fatalf("%d requests went out with %s unreadable, want none", h.n(), mode)
			}
			as, _ := b.Engine.RowStatus(ctx, a, system.TriggerActionPath, hookID)
			if as["deliveries-pending"] != 1 && as["deliveries-pending"] != "1" {
				t.Fatalf("the delivery isn't kept queued: %v", as)
			}
			if !strings.Contains(as["last-result"].(string), "secret") {
				t.Fatalf("nothing says the secret failed: %v", as)
			}

			// Positive control: the secret reads again, and the retry is authenticated or signed.
			if err := os.Rename(dir+".off", dir); err != nil {
				t.Fatal(err)
			}
			*now = now.Add(time.Hour)
			sub.SendDue(ctx)
			if h.n() != 1 {
				t.Fatalf("%d requests after the secret came back, want 1", h.n())
			}
			r := h.reqs[0]
			if mode == "auth" && r.Header.Get("Authorization") != "Bearer not-a-real-token" {
				t.Fatalf("Authorization %q", r.Header.Get("Authorization"))
			}
			if mode == "hmac-secret" {
				if err := tr.Verify([]byte("Bearer not-a-real-token"), r.Header.Get(tr.HeaderTimestamp), r.Header.Get(tr.HeaderSignature), h.body[0], *now, time.Minute); err != nil {
					t.Fatalf("signature: %v", err)
				}
			}
		})
	}
}

// A webhook queue file a power cut left torn doesn't stop the subsystem being built, which
// stopped the daemon before it applied any config. The box boots, the file is set aside, and an
// alarm says the queued deliveries were lost. The control is a box with a whole queue file: no alarm.
func TestATornWebhookQueueRaisesAnAlarmAndBoots(t *testing.T) {
	for _, torn := range []bool{false, true} {
		dir := t.TempDir()
		content := "[]"
		if torn {
			content = `[{"id":"1","trig`
		}
		if err := os.WriteFile(filepath.Join(dir, "webhook-queue.json"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		sub, err := rtrig.New(rtrig.Options{Dir: dir, Sender: tr.InProcess{}})
		if err != nil {
			t.Fatalf("torn %v: the subsystem wasn't built: %v", torn, err)
		}
		b := testbox.NewWith(t, testbox.With{Objects: system.TriggerObjects, Subsystems: []recon.Subsystem{sub}})
		if _, err := b.Engine.Reconcile(context.Background(), "test"); err != nil {
			t.Fatal(err)
		}
		var detail string
		for _, a := range b.Engine.Alarms() {
			if a.Kind == "trigger-queue-broken" {
				detail = a.Detail
			}
		}
		switch {
		case torn && !strings.Contains(detail, "webhook-queue.json.broken-"):
			t.Errorf("no alarm names the set-aside queue: %q (%v)", detail, b.Engine.Alarms())
		case !torn && detail != "":
			t.Errorf("control: a whole queue raised %q", detail)
		}
	}
}

// A one-shot action fires only on the active box of a pair. The same change on a standby sends
// nothing and, as the control, on an active box sends one webhook. IPv4 and IPv6 receivers alike: the
// delivery is the same code, so both are checked.
func TestStandbyFiresNoOneShot(t *testing.T) {
	for _, tc := range []struct {
		name    string
		standby bool
		want    int
	}{{"active control", false, 1}, {"standby", true, 0}} {
		for _, host := range []string{"127.0.0.1:0", "[::1]:0"} {
			t.Run(tc.name+" "+host, func(t *testing.T) {
				ln, err := net.Listen("tcp", host)
				if err != nil {
					t.Skipf("no listener on %s: %v", host, err)
				}
				h := &hook{}
				srv := httptest.NewUnstartedServer(h)
				srv.Listener.Close()
				srv.Listener = ln
				srv.Start()
				defer srv.Close()
				b, sub, now, _ := setupStandby(t, func() bool { return tc.standby })
				a := b.Session("alice")
				c := b.Candidate(a)
				tid := b.Add(a, c, system.TriggerPath, F{"name": "lte-down", "clear-after": "0s", "boot-grace": "0s"})
				b.Add(a, c, system.TriggerConditionPath, F{"trigger": tid, "object": "/test/link/lte0", "field": "running", "state": "no"})
				b.Add(a, c, system.TriggerActionPath, F{"trigger": tid, "when": "on-activate", "type": "webhook", "url": srv.URL + "/fw", "allow-http": true, "allow-local": true, "body": `{"t":"{trigger}"}`})
				b.MustApply(a, c)
				ctx := context.Background()
				sub.Step(ctx)
				if err := b.Kernel.Do("delete", "link/lte0", nil); err != nil {
					t.Fatal(err)
				}
				*now = now.Add(time.Second)
				sub.Step(ctx)
				sub.SendDue(ctx)
				if h.n() != tc.want {
					t.Fatalf("%d webhooks, want %d", h.n(), tc.want)
				}
			})
		}
	}
}

// A webhook to the box itself needs allow-local on its action (A-3600): without it the delivery is
// refused by the sender, in both families, the receiver sees nothing, and the action says why; with it
// (the control) the same receiver is reached.
func TestAllowLocalGatesLocalWebhook(t *testing.T) {
	for _, allow := range []bool{false, true} {
		for _, host := range []string{"127.0.0.1:0", "[::1]:0"} {
			t.Run(strings.Join([]string{map[bool]string{false: "refused", true: "allowed"}[allow], host}, " "), func(t *testing.T) {
				ln, err := net.Listen("tcp", host)
				if err != nil {
					t.Skipf("no listener on %s: %v", host, err)
				}
				h := &hook{}
				srv := httptest.NewUnstartedServer(h)
				srv.Listener.Close()
				srv.Listener = ln
				srv.Start()
				defer srv.Close()
				b, sub, now, _ := setup(t)
				a := b.Session("alice")
				c := b.Candidate(a)
				tid := b.Add(a, c, system.TriggerPath, F{"name": "lte-down", "clear-after": "0s", "boot-grace": "0s"})
				b.Add(a, c, system.TriggerConditionPath, F{"trigger": tid, "object": "/test/link/lte0", "field": "running", "state": "no"})
				hookID := b.Add(a, c, system.TriggerActionPath, F{"trigger": tid, "when": "on-activate", "type": "webhook", "url": srv.URL + "/fw", "allow-http": true, "allow-local": allow})
				b.MustApply(a, c)
				ctx := context.Background()
				sub.Step(ctx)
				if err := b.Kernel.Do("delete", "link/lte0", nil); err != nil {
					t.Fatal(err)
				}
				*now = now.Add(time.Second)
				sub.Step(ctx)
				sub.SendDue(ctx)
				as, _ := b.Engine.RowStatus(ctx, a, system.TriggerActionPath, hookID)
				res, _ := as["last-result"].(string)
				if allow {
					if h.n() != 1 || !strings.Contains(res, "HTTP 204") {
						t.Fatalf("allow-local: %d webhooks, result %q", h.n(), res)
					}
					return
				}
				if h.n() != 0 || !strings.Contains(res, "allow-local") {
					t.Fatalf("no allow-local: %d webhooks, result %q", h.n(), res)
				}
			})
		}
	}
}
