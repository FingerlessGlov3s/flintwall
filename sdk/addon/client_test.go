package addon_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"flintwall.org/flintwall/sdk/addon"
	"flintwall.org/flintwall/sdk/addon/fake"
)

func TestClientAgainstTheFake(t *testing.T) {
	ctx := context.Background()
	f := fake.New()
	f.Rows["/interface/wireguard"] = []map[string]any{{"id": "t1", "name": "vpn0"}}
	f.Readable = []string{"/interface/wireguard"}
	f.Claims["/interface/wireguard/vpn0"] = []string{"private-key"}
	f.PublishAt["/interface/wireguard/peer"] = "interface=vpn0"
	srv := httptest.NewServer(f)
	defer srv.Close()
	c := addon.NewHTTP(srv.Client(), srv.URL)

	if err := c.Ready(ctx); err != nil || f.Ready != 1 {
		t.Fatal("ready", err)
	}
	rows, err := c.Rows(ctx, "/interface/wireguard")
	if err != nil || len(rows) != 1 || rows[0]["name"] != "vpn0" {
		t.Fatalf("rows: %v %v", rows, err)
	}
	if _, err := c.Rows(ctx, "/firewall/rule"); err == nil {
		t.Fatal("read outside its scopes")
	}
	r, err := c.Set(ctx, "/interface/wireguard", "vpn0", map[string]any{"private-key": "k"}, nil)
	if err != nil || r.Revision != 1 {
		t.Fatalf("set: %+v %v", r, err)
	}
	stale := int64(0)
	if _, err := c.Set(ctx, "/interface/wireguard", "vpn0", map[string]any{"private-key": "k2"}, &stale); !addon.Conflict(err) {
		t.Fatalf("a stale write: %v", err)
	}
	if _, err := c.Set(ctx, "/interface/wireguard", "vpn0", map[string]any{"mtu": 1400}, nil); err == nil {
		t.Fatal("set a field it has no claim on")
	}
	p, err := c.Publish(ctx, "/interface/wireguard/peer", map[string]any{"interface": "vpn0", "public-key": "x"})
	if err != nil || p.ID == "" {
		t.Fatalf("publish: %v", err)
	}
	if _, err := c.Publish(ctx, "/interface/wireguard/peer", map[string]any{"interface": "other"}); err == nil {
		t.Fatal("published outside its scope")
	}
	if err := c.Withdraw(ctx, "/interface/wireguard/peer", p.ID); err != nil {
		t.Fatal(err)
	}
	f.Burst = f.Burst + 4 // the writes so far, then one more
	if _, err := c.Set(ctx, "/interface/wireguard", "vpn0", map[string]any{"private-key": "k3"}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Set(ctx, "/interface/wireguard", "vpn0", map[string]any{"private-key": "k4"}, nil); !addon.RateLimited(err) {
		t.Fatalf("over the rate: %v", err)
	}
	if err := c.Status(ctx, "provider down", true); err != nil || !f.Failed {
		t.Fatal("status")
	}
}

// A-784: the fake answers a singleton's read with its row, as the box does, so an addon's settings
// row reads the same in a test as on a box; a collection still reads as rows.
func TestFakeSingletonRow(t *testing.T) {
	f := fake.New()
	f.Singletons["/addon/x"] = map[string]any{"id": "singleton", "username": "lab"}
	f.Rows["/addon/x/tunnel"] = []map[string]any{{"id": "T1", "name": "t0"}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	c := addon.NewHTTP(http.DefaultClient, srv.URL)
	r, err := c.Row(context.Background(), "/addon/x", "")
	if err != nil || r["username"] != "lab" {
		t.Fatalf("singleton: %v %v", r, err)
	}
	rows, err := c.Rows(context.Background(), "/addon/x/tunnel")
	if err != nil || len(rows) != 1 {
		t.Fatalf("collection: %v %v", rows, err)
	}
}

// A path with a . or .. segment is refused by the client, however it is spelled, not sent
// for a server's mux to clean into another object's path. An ordinary path is the control.
func TestClientRefusesDotSegments(t *testing.T) {
	ctx := context.Background()
	f := fake.New()
	f.Rows["/interface/wireguard"] = []map[string]any{{"id": "t1", "name": "vpn0"}}
	f.Readable = []string{"/interface/wireguard"}
	srv := httptest.NewServer(f)
	defer srv.Close()
	c := addon.NewHTTP(srv.Client(), srv.URL)
	if _, err := c.Rows(ctx, "/interface/wireguard"); err != nil {
		t.Fatalf("the control: %v", err)
	}
	for _, p := range []string{"/interface/../system", "/interface/wireguard/..", "/interface/./wireguard"} {
		if _, err := c.Rows(ctx, p); err == nil || !strings.Contains(err.Error(), "segment") {
			t.Errorf("%s: %v", p, err)
		}
	}
	if _, err := c.Set(ctx, "/interface/wireguard", "../x", map[string]any{}, nil); err == nil {
		t.Error("a row id of .. was sent")
	}
}

// Published lists what the addon published under a path and nothing under another, and follows a
// withdraw (A-2490).
func TestClientPublishedList(t *testing.T) {
	ctx := context.Background()
	f := fake.New()
	f.PublishAt["/firewall/port-map/entry"] = ""
	srv := httptest.NewServer(f)
	defer srv.Close()
	c := addon.NewHTTP(srv.Client(), srv.URL)
	if ids, err := c.Published(ctx, "/firewall/port-map/entry"); err != nil || ids == nil || len(ids) != 0 {
		t.Fatalf("nothing published: %#v %v", ids, err)
	}
	a, err := c.Publish(ctx, "/firewall/port-map/entry", map[string]any{"map": "m"})
	if err != nil {
		t.Fatal(err)
	}
	if ids, err := c.Published(ctx, "/firewall/port-map/entry"); err != nil || len(ids) != 1 || ids[0] != a.ID {
		t.Fatalf("one published: %v %v", ids, err)
	}
	if ids, _ := c.Published(ctx, "/firewall/port-map"); len(ids) != 0 {
		t.Fatalf("another path: %v", ids)
	}
	if err := c.Withdraw(ctx, "/firewall/port-map/entry", a.ID); err != nil {
		t.Fatal(err)
	}
	if ids, _ := c.Published(ctx, "/firewall/port-map/entry"); len(ids) != 0 {
		t.Fatalf("after the withdraw: %v", ids)
	}
}
