// Package notification is /system/notification: the destinations of the notifier, kept current with the
// config, their status, and the test action.
package notification

import (
	"context"
	"fmt"
	"reflect"
	"time"

	"flintwall.org/flintwall/internal/notify"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
)

// Secrets resolves a secret reference, inside Apply and the test action only.
type Secrets interface {
	Get(ref string) ([]byte, error)
}

// Subsystem is /system/notification.
type Subsystem struct {
	N       *notify.Notifier
	Secrets Secrets
	Now     func() time.Time
	// Raised gives the alarms that are raised now. The notifier is told of them once, at the first
	// apply: they were loaded from disk at start and never passed the alarm hook, so one raised before
	// a restart and still raised after it would otherwise never be mailed. Nil tells it nothing.
	Raised func() []notify.Event

	applied []notify.Destination
}

// New returns the subsystem, with the real SMTP sender unless the notifier is given.
func New(n *notify.Notifier, secrets Secrets) *Subsystem {
	if n == nil {
		n = notify.New(notify.SMTP(30*time.Second, nil), nil)
	}
	return &Subsystem{N: n, Secrets: secrets, Now: time.Now}
}

// Name implements recon.Subsystem.
func (s *Subsystem) Name() string { return "notification" }

// DependsOn implements recon.Subsystem. A source address has to be on the box.
func (s *Subsystem) DependsOn() []string { return []string{"addresses"} }

func strs(v schema.Value) []string {
	var out []string
	for _, it := range v.Items() {
		out = append(out, it.Str())
	}
	return out
}

// Desired implements recon.Subsystem: the destinations, with the password as a reference.
func (s *Subsystem) Desired(e *schema.Effective) (recon.State, error) {
	var out []notify.Destination
	for _, r := range e.Rows(system.NotificationPath) {
		dg, _ := schema.ParseDuration(r.Get("digest").Str())
		out = append(out, notify.Destination{Name: r.Get("name").Str(), Enabled: r.Enabled(), Server: r.Get("server").Str(), Port: int(r.Get("port").Int()),
			Security: r.Get("security").Str(), CheckCert: r.Get("check-certificate").Bool(), User: r.Get("user").Str(), PasswordRef: r.Get("password").Str(),
			From: r.Get("from").Str(), To: strs(r.Get("to")), MinSeverity: r.Get("min-severity").Str(), Sources: strs(r.Get("sources")), Digest: dg,
			SrcAddress: r.Get("src-address").Str(), AllowLocal: r.Get("allow-local").Bool()})
	}
	return out, nil
}

// Actual implements recon.Subsystem.
func (s *Subsystem) Actual(context.Context) (recon.State, error) { return s.applied, nil }

// Plan implements recon.Subsystem.
func (s *Subsystem) Plan(desired, actual recon.State) []recon.Op {
	d, _ := desired.([]notify.Destination)
	a, _ := actual.([]notify.Destination)
	if actual != nil && reflect.DeepEqual(d, a) && (len(d) > 0 || s.applied != nil) {
		return nil
	}
	if len(d) == 0 && len(a) == 0 {
		return nil
	}
	return []recon.Op{{Kind: "update", Object: "notification", Detail: fmt.Sprintf("%d destinations", len(d)), Impact: schema.Live, Data: d}}
}

// Check implements recon.Subsystem.
func (s *Subsystem) Check(context.Context, []recon.Op) error { return nil }

func (s *Subsystem) resolve(d notify.Destination) (notify.Destination, error) {
	if d.PasswordRef != "" && s.Secrets != nil {
		b, err := s.Secrets.Get(d.PasswordRef)
		if err != nil {
			return d, fmt.Errorf("the password of %s can't be read: %w", d.Name, err)
		}
		d.Password = string(b)
	}
	return d, nil
}

// Apply implements recon.Subsystem: the notifier takes the destinations, passwords resolved here.
func (s *Subsystem) Apply(_ context.Context, ops []recon.Op) error {
	for _, op := range ops {
		ds := op.Data.([]notify.Destination)
		live := make([]notify.Destination, 0, len(ds))
		for _, d := range ds {
			r, err := s.resolve(d)
			if err != nil {
				return err
			}
			live = append(live, r)
		}
		if s.Raised != nil {
			s.N.Replay(s.Raised())
			s.Raised = nil
		}
		s.N.SetDestinations(live)
		s.applied = ds
	}
	return nil
}

// Verify implements recon.Subsystem.
func (s *Subsystem) Verify(_ context.Context, desired recon.State) []recon.Drift {
	d, _ := desired.([]notify.Destination)
	if !reflect.DeepEqual(d, s.applied) && (len(d) > 0 || len(s.applied) > 0) {
		return []recon.Drift{{Object: "notification", Field: "destinations", Want: "as committed", Got: "different"}}
	}
	return nil
}

// StatusPaths implements recon.StatusSource.
func (s *Subsystem) StatusPaths() []string { return []string{system.NotificationPath} }

// Status implements recon.StatusSource.
func (s *Subsystem) Status(_ context.Context, row schema.EffRow) (map[string]any, error) {
	return s.statusFor(row.Get("name").Str()), nil
}

func (s *Subsystem) statusFor(name string) map[string]any {
	st := s.N.Status(name)
	sent := ""
	if !st.LastSent.IsZero() {
		sent = st.LastSent.UTC().Format(time.RFC3339)
	}
	return map[string]any{"queued": st.Queued, "last-sent": sent, "last-error": st.LastError, "dropped": st.Dropped}
}

// ActionPaths implements recon.ActionSource.
func (s *Subsystem) ActionPaths() []string { return []string{system.NotificationPath} }

// Action implements recon.ActionSource: test.
func (s *Subsystem) Action(ctx context.Context, _, name string, row *schema.EffRow, _ string, args map[string]any) (map[string]any, error) {
	if name != "test" {
		return nil, recon.ErrNoAction
	}
	want, _ := args["name"].(string)
	if row != nil {
		want = row.Get("name").Str()
	}
	res := map[string]any{}
	n := 0
	for _, d := range s.applied {
		if (want != "" && d.Name != want) || !d.Enabled {
			continue
		}
		n++
		r, err := s.resolve(d)
		if err == nil {
			err = s.N.SendNow(ctx, r, notify.Message{Subject: "[" + d.Name + "] test", Body: "This is a test message from the box, sent by the test action.\n"})
		}
		if err != nil {
			res[d.Name] = "failed: " + err.Error()
		} else {
			res[d.Name] = "sent"
		}
	}
	if n == 0 {
		if want != "" {
			return nil, recon.BadArg("name", "E-NOTIFY-4", "no enabled destination called %q is in the running config", want)
		}
		return nil, recon.Refused("E-NOTIFY-5", "no enabled destination is in the running config")
	}
	return res, nil
}

// Run flushes the queues until ctx ends.
func (s *Subsystem) Run(ctx context.Context) { s.N.Run(ctx) }
