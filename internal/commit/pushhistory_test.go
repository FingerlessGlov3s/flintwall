package commit_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/logd"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// The History's live tail (A-4805): one pair of follows (the log's and the connection log's) for every subscriber of
// one filter; a record's own log=yes line is folded into its row and never sent as a row; a denied line with no
// record is sent once its wait is over; a subscriber who may not read the log is sent the records' rows without
// their log text, and the packet log's rows are counted as withheld. Controls: the administrator is sent the line's
// row and the log text; IPv4 and IPv6 alike.
func TestPushHistoryTail(t *testing.T) {
	x := newCredBox(t)
	// carol reads the firewall's paths and not the log (the test box has no firewall objects of its own, so her
	// rights are given here as a group's rules would give them).
	carol := commit.Actor{User: "carol", Via: "web", Perms: map[commit.Perm]bool{commit.PermRead: true},
		Allow: func(path, _ string) bool { return strings.HasPrefix(path, "/firewall") }}
	if carol.CanRead("/log") || !carol.CanRead(fwschema.HistoryPath) {
		t.Fatalf("the test's group: log %v, history %v", carol.CanRead("/log"), carol.CanRead(fwschema.HistoryPath))
	}
	rig := newPushRig(t, x.Box)
	rig.reads.set(fwschema.HistoryPath, `{"rows":[]}`)
	var mu sync.Mutex
	var lineEach []func(logd.Entry)
	var recEach []func(map[string]any)
	rig.r.SetFollow(func(ctx context.Context, f logd.Filter, each func(logd.Entry), lost func(uint64)) error {
		if len(f.Topics) != 1 || f.Topics[0] != "firewall" {
			t.Errorf("the history follows the log's %v", f.Topics)
		}
		mu.Lock()
		lineEach = append(lineEach, each)
		mu.Unlock()
		<-ctx.Done()
		return nil
	})
	rig.r.SetRecordFollow(func(ctx context.Context, each func(map[string]any), lost func(uint64)) error {
		mu.Lock()
		recEach = append(recEach, each)
		mu.Unlock()
		<-ctx.Done()
		return nil
	})
	pc, pa := rig.sock(t, carol), rig.sock(t, x.root)
	req := commit.PushReq{ID: "h", Kind: "history", Path: fwschema.HistoryPath}
	pc.Subscribe(req)
	pa.Subscribe(req)
	deadline := time.Now().Add(3 * time.Second)
	for {
		mu.Lock()
		n, m := len(lineEach), len(recEach)
		mu.Unlock()
		if n >= 1 && m >= 1 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	if len(lineEach) != 1 || len(recEach) != 1 {
		t.Fatalf("%d log follows and %d record follows for one filter, want 1 and 1", len(lineEach), len(recEach))
	}
	line, record := lineEach[0], recEach[0]
	mu.Unlock()
	for _, ps := range []*commit.PushSock{pc, pa} {
		if f := one(t, ps, "the tail's start"); f["live"] != true || f["type"] != "history" {
			t.Fatalf("want the live notice first: %v", f)
		}
	}
	for _, fam := range []struct{ a, b, ea, eb string }{
		{"192.0.2.10", "198.51.100.20", "192.0.2.10:40002", "198.51.100.20:22"},
		{"2001:db8:1::10", "2001:db8:ffff::20", "[2001:db8:1::10]:40002", "[2001:db8:ffff::20]:22"},
	} {
		now := rig.now
		ts := now.UTC().Format(time.RFC3339Nano)
		// A log=yes line of an allowed connection, then its record a moment later.
		line(logd.Entry{ID: 501, Time: now, Topic: "firewall", Message: "fw", Fields: logd.Fields{{K: "action", V: "accept"}, {K: "rule", V: "ssh-out"}, {K: "zone-pair", V: "LAN->WAN"}, {K: "proto", V: "tcp"}, {K: "src", V: fam.a}, {K: "spt", V: "40002"}, {K: "dst", V: fam.b}, {K: "dpt", V: "22"}}})
		rig.tick(time.Second)
		if fs := frames(t, pa); len(fs) != 0 {
			t.Fatalf("%s: a line was sent before its record could come: %v", fam.a, fs)
		}
		record(map[string]any{"sequence": 41, "time": ts, "event": "connection-start", "rule": "ssh-out", "from-zone": "LAN", "to-zone": "WAN", "protocol": "tcp", "src": fam.ea, "dst": fam.eb, "connection-id": "900", "verdict": "accepted"})
		// A denied line no record will come for.
		line(logd.Entry{ID: 502, Time: rig.now, Topic: "firewall", Message: "fw", Fields: logd.Fields{{K: "action", V: "drop"}, {K: "rule", V: "deny-telnet"}, {K: "zone-pair", V: "WAN->LAN"}, {K: "proto", V: "tcp"}, {K: "src", V: fam.b}, {K: "spt", V: "6000"}, {K: "dst", V: fam.a}, {K: "dpt", V: "23"}}})
		rig.tick(0)
		fa, fc := one(t, pa, "the record"), one(t, pc, "carol's record")
		ra, rc := fa["rows"].([]any), fc["rows"].([]any)
		if len(ra) != 1 || ra[0].(map[string]any)["id"] != "c41" || ra[0].(map[string]any)["logged"] != true || ra[0].(map[string]any)["state"] != "open" {
			t.Errorf("%s: the administrator's record row: %v", fam.a, fa)
		}
		if len(rc) != 1 || rc[0].(map[string]any)["logged"] != nil || strings.Contains(string(mustJSON(t, fc)), "log-text") {
			t.Errorf("%s: carol's record row carries the log: %v", fam.a, fc)
		}
		rig.tick(5 * time.Second)
		fa, fc = one(t, pa, "the denied line"), one(t, pc, "carol's withheld line")
		if ra := fa["rows"].([]any); len(ra) != 1 || ra[0].(map[string]any)["id"] != "p502" || ra[0].(map[string]any)["kind"] != "denied" {
			t.Errorf("%s: the denied line's row: %v", fam.a, fa)
		}
		if fc["withheld"] != json.Number("1") || len(fc["rows"].([]any)) != 0 {
			t.Errorf("%s: carol, who can't read the log: %v", fam.a, fc)
		}
		rig.tick(30 * time.Second)
		frames(t, pa)
		frames(t, pc)
	}
	pc.Close()
	pa.Close()
	if _, nf, _ := rig.r.Stats(); nf != 0 {
		t.Errorf("%d follows left after every subscriber went", nf)
	}
	_ = fmt.Sprint
}
