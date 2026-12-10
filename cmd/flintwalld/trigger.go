package main

import (
	"context"
	"flag"
	"log/slog"
	"os/user"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/notify"
	trigrecon "flintwall.org/flintwall/internal/recon/trigger"
	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/trigger"
)

var (
	notifyHelper = flag.String("notify-helper", "/usr/libexec/flintwall/fw-notify", "sends triggers' webhooks, run as notify-user")
	notifyUser   = flag.String("notify-user", "flintwall-notify", "the user webhooks are sent as, which owner-user can match")
)

// notifySender finds the webhook user. Without it nothing is sent, and deliveries wait in the
// queue with the reason, so a webhook never goes out as root.
func notifySender(log *slog.Logger) trigger.Helper {
	h := trigger.Helper{Path: *notifyHelper}
	u, err := user.Lookup(*notifyUser)
	if err != nil {
		log.Error("no webhook user: triggers' webhooks wait in the queue", "user", *notifyUser, "error", err)
		return h
	}
	uid, err1 := strconv.ParseUint(u.Uid, 10, 32)
	gid, err2 := strconv.ParseUint(u.Gid, 10, 32)
	if err1 != nil || err2 != nil || uid == 0 {
		log.Error("the webhook user isn't usable: triggers' webhooks wait in the queue", "user", *notifyUser)
		return h
	}
	h.UID, h.GID, h.Ready = uint32(uid), uint32(gid), true
	return h
}

// mailNotifier is the alarm notifier. Its mail goes out through the helper, as the notify user, as
// webhooks do, and with no such user it waits in the queue: the core's own root process never holds
// the SMTP dialogue or the TLS handshake with a remote server.
func mailNotifier(run notify.Runner, stateDir string, log *slog.Logger) *notify.Notifier {
	n := notify.New(notify.ViaHelper(run, 30*time.Second), nil)
	n.OnError = func(err error) { log.Error("alarm mail", "topic", "notify", "error", err) }
	if stateDir != "" {
		// What waits to be sent is kept across a restart. Without it mail still goes, and a restart in an
		// outage would lose the queue: said, not silent.
		if d, err := store.OpenDir(stateDir); err != nil {
			log.Error("alarm mail: its queue can't be kept across a restart", "topic", "notify", "error", err)
		} else if err := n.Persist(d); err != nil {
			log.Error("alarm mail: its queue can't be read, so the mail that waited is lost", "topic", "notify", "error", err)
		}
	}
	return n
}

// haStandby is the standby test the OSPF stub router and the trigger subsystem are given: true for any role
// that is not active, a fault included, as the box is not forwarding then. HA off has no role and is active.
func haStandby(role func() string) func() bool {
	return func() bool {
		r := role()
		return r != "" && r != "active"
	}
}

// triggers makes the trigger subsystem and starts its loop.
func triggers(ctx context.Context, root string, engine *atomic.Pointer[commit.Engine], ad *addons, standby func() bool, log *slog.Logger) (*trigrecon.Subsystem, error) {
	s, err := trigrecon.New(trigrecon.Options{
		Dir:    filepath.Join(root, "trigger"),
		Sender: notifySender(log),
		Log:    log,
		// One-shot actions fire only on the active box of a pair.
		Standby: standby,
		Core: func() trigrecon.Core {
			if e := engine.Load(); e != nil {
				return e
			}
			return nil
		},
		AddonEvent: func(trig, action, event string) {
			// Every installed addon's board: the event stream sends it only to those whose
			// manifest subscribes to trigger.addon-event.
			for _, rec := range ad.host.Installed() {
				ad.board.Set(rec.Name, trig+"/"+action, map[string]any{"trigger": trig, "event": event, "time": time.Now().UTC().Format(time.RFC3339Nano)})
			}
		},
	})
	if err != nil {
		return nil, err
	}
	ad.whMu.Lock()
	ad.webhooks = s
	ad.whMu.Unlock()
	go s.Run(ctx)
	return s, nil
}
