package commit_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/dhcpsrv"
	dnss "flintwall.org/flintwall/internal/schema/dns"
	"flintwall.org/flintwall/internal/schema/firewall"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// resolverCheck stands in for the resolver: its check refuses with a message that quotes what the
// check printed, the way unbound-checkconf's output quotes the custom text. It is Sensitive, as the
// real one is.
type resolverCheck struct{ refuse bool }

type quoted struct{ out string }

func (q *quoted) Error() string   { return "unbound-checkconf refuses the config: " + q.out }
func (q *quoted) Redacted() error { return errors.New("unbound-checkconf refuses the config") }

func (r *resolverCheck) Name() string                                   { return "resolver" }
func (r *resolverCheck) DependsOn() []string                            { return nil }
func (r *resolverCheck) Desired(*schema.Effective) (recon.State, error) { return "d", nil }
func (r *resolverCheck) Actual(context.Context) (recon.State, error)    { return "a", nil }
func (r *resolverCheck) Plan(d, a recon.State) []recon.Op {
	return []recon.Op{{Kind: "reload", Object: "unbound"}}
}
func (r *resolverCheck) Check(context.Context, []recon.Op) error {
	if r.refuse {
		return &quoted{out: "/etc/shadow: root:SECRET-LINE"}
	}
	return nil
}
func (r *resolverCheck) Apply(context.Context, []recon.Op) error           { return nil }
func (r *resolverCheck) Verify(context.Context, recon.State) []recon.Drift { return nil }

func rawBox(t *testing.T, chk *resolverCheck) *testbox.Box {
	objs := append(dnss.Objects(), system.CertObjects()...)
	objs = append(objs, firewall.Objects()...)
	objs = append(objs, &dhcpsrv.Network)
	return testbox.NewWith(t, testbox.With{Objects: objs, Subsystems: []recon.Subsystem{chk}})
}

func dnsWriter(perms ...commit.Perm) commit.Actor {
	a := commit.Actor{User: "dora", Via: "api", Perms: map[commit.Perm]bool{commit.PermRead: true, commit.PermWrite: true, commit.PermCommit: true}}
	for _, p := range perms {
		a.Perms[p] = true
	}
	return a
}

func isPerm(err error) bool {
	var ce *commit.Error
	return errors.As(err, &ce) && len(ce.Problems) > 0 && ce.Problems[0].Code == "E-PERM"
}

// A group limited to /ip/dns cannot set the resolver's custom text without dns-raw; the same
// actor sets an ordinary setting, and an actor with dns-raw sets the text (the positive controls).
// Both fields, and staging and commit.
func TestCustomTextNeedsDNSRaw(t *testing.T) {
	b := rawBox(t, &resolverCheck{})
	ack := func(r *commit.Request) { r.Acknowledge = []string{"W-DNS-18"} }
	for _, field := range []string{"custom-server", "custom-toplevel"} {
		text := "harden-glue: no"
		if field == "custom-toplevel" {
			text = "stub-zone:\n\tname: stub.example.\n\tstub-addr: 2001:db8::53"
		}
		plain := dnsWriter()
		c := b.Candidate(plain)
		if _, _, err := b.Engine.Set(plain, c, dnss.Path, "", testbox.F{field: text}, false); !isPerm(err) {
			t.Errorf("%s staged without dns-raw: %v", field, err)
		}
		// Control: another setting of the same object is staged and committed by the same actor.
		if _, _, err := b.Engine.Set(plain, c, dnss.Path, "", testbox.F{"verbosity": 2}, false); err != nil {
			t.Fatalf("control: %v", err)
		}
		b.MustApply(plain, c)

		raw := dnsWriter(commit.PermDNSRaw)
		c = b.Candidate(raw)
		b.Set(raw, c, dnss.Path, "", testbox.F{field: text})
		b.MustApply(raw, c, ack)

		// Someone else's staged text is met at commit: the candidate was staged by an actor who held
		// dns-raw and committed by one who does not.
		c = b.Candidate(raw)
		b.Set(raw, c, dnss.Path, "", testbox.F{field: text + "\n"})
		rep := b.Commit(plain, c, ack)
		if rep.Status == commit.StatusApplied {
			t.Errorf("%s: a commit by an actor without dns-raw applied", field)
		}
		_ = b.Engine.Discard(raw, c)

		// Unchanged text is not new: the same actor stages and commits another change while it stays.
		c = b.Candidate(plain)
		if _, _, err := b.Engine.Set(plain, c, dnss.Path, "", testbox.F{field: text, "verbosity": 0}, false); err != nil {
			t.Errorf("%s: sending the text back unchanged was refused: %v", field, err)
		}
		b.MustApply(plain, c, ack)
		// Clearing it asks for nothing.
		c = b.Candidate(plain)
		b.Set(plain, c, dnss.Path, "", testbox.F{field: nil})
		b.MustApply(plain, c)
	}
}

// The commit-time check also meets text that reached the candidate by a route staging does not
// see, here the actor's own session with the permission taken away between the two.
func TestCustomTextCommitCheckIsRefusedForAnActorWithoutIt(t *testing.T) {
	b := rawBox(t, &resolverCheck{})
	raw := dnsWriter(commit.PermDNSRaw)
	c := b.Candidate(raw)
	b.Set(raw, c, dnss.Path, "", testbox.F{"custom-server": "harden-glue: no"})
	rep := b.Commit(dnsWriter(), c, func(r *commit.Request) { r.Acknowledge = []string{"W-DNS-18"} })
	found := false
	for _, p := range rep.Problems {
		if p.Code == "E-PERM" && p.Rule == "dns-raw" && p.Field == "custom-server" {
			found = true
		}
	}
	if !found || rep.Status == commit.StatusApplied {
		t.Fatalf("status %s, problems %+v", rep.Status, rep.Problems)
	}
}

// The check's output is kept out of the refusal for an actor without dns-raw, and shown to one with
// it. Any other refusal of the same step is shown to both.
func TestCheckOutputOnlyForDNSRaw(t *testing.T) {
	chk := &resolverCheck{}
	b := rawBox(t, chk)
	raw := dnsWriter(commit.PermDNSRaw)
	c := b.Candidate(raw)
	b.Set(raw, c, dnss.Path, "", testbox.F{"custom-server": "harden-glue: no"})
	b.MustApply(raw, c, func(r *commit.Request) { r.Acknowledge = []string{"W-DNS-18"} })

	chk.refuse = true
	for _, tc := range []struct {
		name string
		a    commit.Actor
		want bool
	}{{"without dns-raw", dnsWriter(), false}, {"with dns-raw", raw, true}} {
		c := b.Candidate(tc.a)
		b.Set(tc.a, c, dnss.Path, "", testbox.F{"verbosity": 2})
		rep := b.Commit(tc.a, c)
		if rep.Failed == nil || rep.Failed.Step != "check" {
			t.Fatalf("%s: %+v %+v", tc.name, rep.Status, rep.Failed)
		}
		shown := strings.Contains(rep.Failed.Error, "SECRET-LINE")
		for _, p := range rep.Problems {
			shown = shown || strings.Contains(p.Message, "SECRET-LINE")
		}
		if shown != tc.want {
			t.Errorf("%s: the check's output shown %v, want %v (%q)", tc.name, shown, tc.want, rep.Failed.Error)
		}
		if !strings.Contains(rep.Failed.Error, "unbound-checkconf refuses the config") {
			t.Errorf("%s: the refusal lost its reason: %q", tc.name, rep.Failed.Error)
		}
		_ = b.Engine.Discard(tc.a, c)
	}
}
