package mdns

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"reflect"
	"sort"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/services"
)

// Subsystem applies /ip/mdns-relay to the engine.
type Subsystem struct {
	e     *Engine
	watch refusingWatch
}

// New returns the subsystem, with an engine that opens nothing until a rule wants it.
func New(log *slog.Logger) *Subsystem { return &Subsystem{e: NewEngine(log)} }

// Engine is the subsystem's engine.
func (s *Subsystem) Engine() *Engine { return s.e }

// Name implements recon.Subsystem.
func (s *Subsystem) Name() string { return "mdns" }

// DependsOn implements recon.Subsystem. Interfaces needn't exist: a rule waits for them.
func (s *Subsystem) DependsOn() []string { return nil }

// RulesFrom reads the enabled rules from config, with aliases in from-address made addresses.
func RulesFrom(e *schema.Effective) []Rule {
	var out []Rule
	for _, r := range e.Rows(services.MDNSRelayPath) {
		if !r.Enabled() {
			continue
		}
		fam := r.Get("family").Str()
		rule := Rule{ID: r.ID, Name: r.Get("name").Str(), From: strs(r.Get("from")), To: strs(r.Get("to")),
			Both: r.Get("direction").Str() == "both", V4: fam != "ipv6", V6: fam != "ipv4", Rate: int(r.Get("rate-limit").Int())}
		for _, t := range strs(r.Get("services")) {
			rule.Services = append(rule.Services, strings.ToLower(t))
		}
		for _, p := range strs(r.Get("instance-name")) {
			rule.Instance = append(rule.Instance, strings.ToLower(p))
		}
		for _, a := range strs(r.Get("from-address")) {
			rule.FromAddr = append(rule.FromAddr, prefixes(e, a)...)
		}
		sort.Strings(rule.From)
		sort.Strings(rule.To)
		sort.Strings(rule.Services)
		if len(strs(r.Get("from-address"))) > 0 && len(rule.FromAddr) == 0 {
			// An alias with nothing in it lets nothing through: an empty list would read as any.
			rule.FromAddr = []netip.Prefix{netip.MustParsePrefix("255.255.255.255/32")}
		}
		out = append(out, rule)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func prefixes(e *schema.Effective, a string) []netip.Prefix {
	if p, _ := services.AliasSources([]string{a}); len(p) > 0 {
		return p
	}
	// A name: the alias's entries field and its enabled /entry rows, read once. An item that is a
	// hostname, another alias's name included, is not followed: no loop can start, and
	// the validator warns about it.
	var items []string
	for _, al := range e.Rows("/firewall/alias-list") {
		if al.Get("name").Str() == a {
			for _, it := range al.Get("entries").Items() {
				items = append(items, it.Str())
			}
		}
	}
	for _, en := range e.Rows("/firewall/alias-list/entry") {
		if en.Get("alias").Str() == a && en.Enabled() {
			items = append(items, en.Get("address").Str())
		}
	}
	p, _ := services.AliasSources(items)
	return p
}

func strs(v schema.Value) []string {
	out := []string{}
	for _, it := range v.Items() {
		out = append(out, it.Str())
	}
	return out
}

// Desired implements recon.Subsystem.
func (s *Subsystem) Desired(e *schema.Effective) (recon.State, error) { return RulesFrom(e), nil }

// Actual implements recon.Subsystem.
func (s *Subsystem) Actual(context.Context) (recon.State, error) {
	rules := s.e.Rules()
	if rules == nil {
		rules = []Rule{}
	}
	return rules, nil
}

func same(a, b []Rule) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	return reflect.DeepEqual(a, b)
}

// Plan implements recon.Subsystem.
func (s *Subsystem) Plan(desired, actual recon.State) []recon.Op {
	d := desired.([]Rule)
	if actual != nil && same(d, actual.([]Rule)) {
		return nil
	}
	detail := fmt.Sprintf("%d rules", len(d))
	if len(d) == 0 {
		detail = "no rules: sockets closed"
	}
	return []recon.Op{{Kind: "update", Object: "mdns-relay", Detail: detail, Impact: schema.Live, Data: d}}
}

// Check implements recon.Subsystem.
func (s *Subsystem) Check(context.Context, []recon.Op) error { return nil }

// Apply implements recon.Subsystem. A socket that can't be opened, such as a port another
// program holds, fails the apply, so the commit says so.
func (s *Subsystem) Apply(_ context.Context, ops []recon.Op) error {
	for _, op := range ops {
		if err := s.e.Apply(op.Data.([]Rule)); err != nil {
			return err
		}
	}
	return nil
}

// Verify implements recon.Subsystem.
func (s *Subsystem) Verify(_ context.Context, desired recon.State) []recon.Drift {
	if !same(desired.([]Rule), s.e.Rules()) {
		return []recon.Drift{{Object: "mdns-relay", Field: "rules", Want: "as committed", Got: "different"}}
	}
	if err := s.e.SocketError(); err != "" {
		return []recon.Drift{{Object: "mdns-relay", Field: "socket", Want: "open", Got: err}}
	}
	return nil
}

// Alerts implements recon.Alerter: a socket the relay couldn't open, and a rule whose tables of names are
// refusing packets.
func (s *Subsystem) Alerts(context.Context, recon.State) []recon.Alert {
	var out []recon.Alert
	if err := s.e.SocketError(); err != "" {
		out = append(out, recon.Alert{Kind: "mdns-relay-socket", Detail: err})
	}
	return append(out, s.refusing()...)
}

// StatusPaths implements recon.StatusSource.
func (s *Subsystem) StatusPaths() []string { return []string{services.MDNSRelayPath} }

// Status implements recon.StatusSource.
func (s *Subsystem) Status(_ context.Context, row schema.EffRow) (map[string]any, error) {
	zero := map[string]uint64{"ipv4": 0, "ipv6": 0}
	dropped := map[string]uint64{}
	for _, r := range Reasons {
		dropped[r] = 0
	}
	out := map[string]any{"state": "disabled", "waiting": []string{}, "queries-relayed": zero, "answers-relayed": zero,
		"goodbyes-relayed": zero, "dropped": dropped, "seen": []Seen{}, "name-conflicts": []Conflict{}}
	st, ok := s.e.Core().Stats(row.ID, time.Now())
	if !ok {
		return out, nil
	}
	out["queries-relayed"], out["answers-relayed"], out["goodbyes-relayed"] = st.Queries, st.Answers, st.Goodbyes
	out["dropped"], out["seen"], out["name-conflicts"] = st.Dropped, st.Seen, st.Conflicts
	waiting := []string{}
	for _, i := range append(strs(row.Get("from")), strs(row.Get("to"))...) {
		if !s.e.Present(i) {
			waiting = append(waiting, i)
		}
	}
	out["waiting"] = waiting
	switch {
	case s.e.SocketError() != "":
		out["state"] = "failed: " + s.e.SocketError()
	case len(waiting) > 0:
		out["state"] = "waiting"
	default:
		out["state"] = "running"
	}
	return out, nil
}

// ActionPaths implements recon.ActionSource.
func (s *Subsystem) ActionPaths() []string { return []string{services.MDNSRelayPath} }

// Action implements recon.ActionSource: browse.
func (s *Subsystem) Action(ctx context.Context, _, name string, row *schema.EffRow, _ string, args map[string]any) (map[string]any, error) {
	if name != "browse" || row == nil {
		return nil, recon.ErrNoAction
	}
	wait := 2 * time.Second
	if w, ok := args["wait"].(string); ok && w != "" {
		d, err := schema.ParseDuration(w)
		if err != nil {
			return nil, recon.BadArg("wait", "E-MDNS-5", "%v", err)
		}
		wait = d
	}
	var rule *Rule
	for _, r := range RulesFrom(row.Effective()) {
		if r.ID == row.ID {
			rule = &r
		}
	}
	if rule == nil {
		return nil, recon.Refused("E-MDNS-6", "rule %s is disabled", row.Get("name").Str())
	}
	found, err := s.e.Browse(ctx, *rule, wait)
	if err != nil {
		return nil, err
	}
	return map[string]any{"instances": found}, nil
}
