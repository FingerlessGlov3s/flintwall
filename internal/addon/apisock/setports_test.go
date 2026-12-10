package apisock

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/testbox"
)

const porter = `{"name":"pf","version":"1.0.0","api-version":1,"publisher":"flintwall","description":"Test",
"processes":[{"name":"main","binary":"bin/x86_64/pf"}],
"capabilities":{"set-ports":%s},
"objects":[{"path":"tunnel","kind":"collection","key":"name","title":"Tunnels","help":"Tunnels.",
 "fields":[{"name":"name","type":"label","required":true,"help":"Name."},
           {"name":"port-service","type":"ref","ref":"/firewall/service-list","help":"The service."}],
 "grants":[{"from":"port-service","set-ports":true}]}]}`

// services stands in for /firewall/service-list and the firewall's set-ports, which keeps what an
// owner set, as the real one does, refusing anyone else.
type services struct{ set map[string]string }

var serviceObject = &schema.Object{Path: "/firewall/service-list", Title: "Services", Help: "Services.", Kind: schema.Collection, Key: "name",
	Fields: []schema.Field{
		{Name: "name", Type: schema.Label, Required: true, Help: "Name."},
		{Name: "protocol", Type: schema.String(64), Help: "Protocols."},
		{Name: "owner", Type: schema.String(128), Help: "Owner."},
	},
	Actions: []schema.Action{{Name: "set-ports", Scope: schema.ScopeRow, Help: "Set ports.", Args: []schema.Field{
		{Name: "owner", Type: schema.String(128), Help: "Owner."},
		{Name: "dst-port", Type: schema.Set(schema.String(16), 64), Help: "Ports."},
	}}}}

func (s *services) Name() string                                      { return "services" }
func (s *services) DependsOn() []string                               { return nil }
func (s *services) Desired(*schema.Effective) (recon.State, error)    { return struct{}{}, nil }
func (s *services) Actual(context.Context) (recon.State, error)       { return struct{}{}, nil }
func (s *services) Plan(recon.State, recon.State) []recon.Op          { return nil }
func (s *services) Check(context.Context, []recon.Op) error           { return nil }
func (s *services) Apply(context.Context, []recon.Op) error           { return nil }
func (s *services) Verify(context.Context, recon.State) []recon.Drift { return nil }
func (s *services) ActionPaths() []string                             { return []string{serviceObject.Path} }
func (s *services) Action(_ context.Context, _, name string, row *schema.EffRow, _ string, args map[string]any) (map[string]any, error) {
	if name != "set-ports" || row == nil {
		return nil, recon.ErrNoAction
	}
	r, _ := row.Effective().Config.Row(serviceObject.Path, row.ID)
	if r.Get("owner").Str() != args["owner"] {
		return nil, fmt.Errorf("only the owner")
	}
	s.set[r.Get("name").Str()] = fmt.Sprint(args["dst-port"])
	return map[string]any{"ok": true}, nil
}

// A-710: an addon sets the ports of a dynamic service its running row grants it, whose owner is the
// addon, through its socket, by the service's name or the grant's id. Refused, each beside that
// control: a service no row of its grants, one whose owner isn't the addon, a manifest without
// set-ports, and another addon. A commit granting a service whose owner isn't the addon is
// E-ADDON-2, and the same commit with the owner set applies.
func TestSetPortsOnAGrantedService(t *testing.T) {
	svc := &services{set: map[string]string{}}
	setup := func(capability, owner string) (func(string) (int, string), *testbox.Box, *commit.Engine) {
		man := strings.Replace(porter, "%s", capability, 1)
		if capability != "true" {
			// A manifest can't grant what its capabilities don't list.
			man = strings.Replace(man, `{"from":"port-service","set-ports":true}`, "", 1)
		}
		cl, _, b, _, _ := setupBox(t, man, 3000, testbox.With{Objects: []*schema.Object{serviceObject}, Subsystems: []recon.Subsystem{svc}},
			func(b *testbox.Box, a commit.Actor, c string) {
				id := b.Add(a, c, serviceObject.Path, map[string]any{"name": "vpn-port", "protocol": "tcp,udp", "owner": owner})
				b.Add(a, c, serviceObject.Path, map[string]any{"name": "other", "protocol": "tcp", "owner": "addon:pf"})
				b.Add(a, c, "/addon/pf/tunnel", map[string]any{"name": "t1", "port-service": id})
			})
		return func(body string) (int, string) { return do(t, cl, "POST", "/addon/set-ports", body) }, b, b.Engine
	}
	post, b, e := setup("true", "addon:pf")
	if code, out := post(`{"service":"vpn-port","ports":["40000"]}`); code != 200 || svc.set["vpn-port"] != "[40000]" {
		t.Fatalf("the control: %d %s %v", code, out, svc.set)
	}
	if code, out := post(`{"service":"vpn-port","ports":[]}`); code != 200 || svc.set["vpn-port"] != "[]" {
		t.Fatalf("no port: %d %s %v", code, out, svc.set)
	}
	if code, _ := post(`{"service":"other","ports":["40001"]}`); code != 403 || svc.set["other"] != "" {
		t.Errorf("a service no row grants: %d %v", code, svc.set)
	}
	if code, _ := post(`{"service":"nothing","ports":["40001"]}`); code != 403 {
		t.Errorf("no such service: %d", code)
	}
	if _, err := e.AddonSetPorts(context.Background(), "addon:other", "vpn-port", []string{"40002"}); err == nil || svc.set["vpn-port"] != "[]" {
		t.Errorf("another addon set pf's service: %v %v", err, svc.set)
	}
	// Taken from pf: the commit giving the granted service another owner is E-ADDON-2, and the
	// same commit giving the ungranted one another owner, the control, applies.
	a := b.Session("alice")
	c := b.Candidate(a)
	b.Set(a, c, serviceObject.Path, "vpn-port", map[string]any{"owner": "someone"})
	if rep := b.Commit(a, c); rep.Status == commit.StatusApplied || !hasCode(rep.Problems, "E-ADDON-2") {
		t.Errorf("an owner that isn't the addon committed: %s %v", rep.Status, rep.Problems)
	}
	c = b.Candidate(a)
	b.Set(a, c, serviceObject.Path, "other", map[string]any{"owner": "someone"})
	if rep := b.Commit(a, c); rep.Status != commit.StatusApplied {
		t.Errorf("the control: %s %v", rep.Status, rep.Problems)
	}

	post, _, _ = setup("false", "addon:pf")
	if code, _ := post(`{"service":"vpn-port","ports":["40003"]}`); code != 403 || svc.set["vpn-port"] == "[40003]" {
		t.Errorf("no set-ports in the manifest: %d", code)
	}
}

func hasCode(ps []schema.Problem, code string) bool {
	for _, p := range ps {
		if p.Code == code {
			return true
		}
	}
	return false
}
