package dhcpd

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// recordingKea answers every command with success and keeps what it was sent.
type recordingKea struct {
	mu   sync.Mutex
	cmds []map[string]any
}

func (k *recordingKea) listen(t *testing.T) string {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "k.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Skip("no unix sockets here: ", err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				line, _ := bufio.NewReader(c).ReadString('\n')
				var m map[string]any
				json.Unmarshal([]byte(line), &m)
				k.mu.Lock()
				k.cmds = append(k.cmds, m)
				k.mu.Unlock()
				c.Write([]byte(`{"result":0,"text":"added"}`))
			}()
		}
	}()
	return sock
}

func (k *recordingKea) sent() []map[string]any {
	k.mu.Lock()
	defer k.mu.Unlock()
	return append([]map[string]any(nil), k.cmds...)
}

// A Kea that starts on a pair gets the peer's live leases of its family, on both families: an
// address with its expiry, a delegated prefix as IA_PD with its length, whose router reaches the
// table so its route goes in. An expired lease, a registration and the other family's lease are
// the controls, never written (A-393).
func TestSeedWritesThePeersLeases(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	peer := []Lease{
		{Family: 4, Address: "192.0.2.50", Type: "address", State: "bound", MAC: "02:00:00:00:00:01", SubnetID: 1, Valid: 3600, CLTT: now},
		{Family: 4, Address: "192.0.2.51", Type: "address", State: "bound", MAC: "02:00:00:00:00:02", SubnetID: 1, Valid: 60, CLTT: now.Add(-time.Hour)},
		{Family: 6, Address: "2001:db8:1:100::/56", Type: "prefix", State: "bound", DUID: "00:03:00:01:02:00:00:00:00:03", IAID: 7, SubnetID: 2,
			Valid: 7200, Preferred: 3600, CLTT: now, Router: "fe80::3"},
		{Family: 6, Address: "2001:db8:0:100::50", Type: "address", State: "bound", DUID: "00:03:00:01:02:00:00:00:00:04", IAID: 1, SubnetID: 2,
			Valid: 7200, Preferred: 3600, CLTT: now},
		{Family: 6, Address: "2001:db8:0:100::beef", Type: "registered", State: "registered", SubnetID: 2, Valid: 7200, CLTT: now},
	}
	s, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	var replicated []Event
	s.SetHA(func(e Event) { replicated = append(replicated, e) }, func(family int) []Lease { return peer })
	ctx := context.Background()
	k4, k6 := &recordingKea{}, &recordingKea{}
	if a, f := s.seedKea(ctx, 4, Control{Socket: k4.listen(t)}); a != 1 || f != 0 {
		t.Errorf("IPv4: %d added, %d failed", a, f)
	}
	if a, f := s.seedKea(ctx, 6, Control{Socket: k6.listen(t)}); a != 2 || f != 0 {
		t.Errorf("IPv6: %d added, %d failed", a, f)
	}
	c4 := k4.sent()
	if len(c4) != 1 || c4[0]["command"] != "lease4-add" {
		t.Fatalf("IPv4 commands: %v", c4)
	}
	a4 := c4[0]["arguments"].(map[string]any)
	if a4["ip-address"] != "192.0.2.50" || a4["hw-address"] != "02:00:00:00:00:01" || int64(a4["expire"].(float64)) != now.Add(time.Hour).Unix() {
		t.Errorf("IPv4 lease: %v", a4)
	}
	pd := false
	for _, c := range k6.sent() {
		if c["command"] != "lease6-add" {
			t.Errorf("IPv6 command %v", c["command"])
		}
		a := c["arguments"].(map[string]any)
		if a["type"] == "IA_PD" {
			pd = a["ip-address"] == "2001:db8:1:100::" && a["prefix-len"].(float64) == 56 && a["iaid"].(float64) == 7
		}
		if a["ip-address"] == "2001:db8:0:100::beef" {
			t.Error("a registration was written into Kea")
		}
	}
	if !pd {
		t.Errorf("the delegation wasn't written as IA_PD: %v", k6.sent())
	}
	var router string
	for _, l := range s.Leases() {
		if l.Address == "2001:db8:1:100::/56" {
			router = l.Router
		}
		if l.Address == "192.0.2.51" {
			t.Error("an expired lease reached the table")
		}
	}
	if router != "fe80::3" {
		t.Errorf("the delegation's router in the table: %q", router)
	}
	if len(replicated) != 3 {
		t.Errorf("%d lease events, want 3 bound", len(replicated))
	}
	// Off a pair, nothing is written.
	s.SetHA(nil, nil)
	k := &recordingKea{}
	s.seedKea(ctx, 4, Control{Socket: k.listen(t)})
	if len(k.sent()) != 0 {
		t.Error("leases written with no pair")
	}
}
