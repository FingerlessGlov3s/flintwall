package logd

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"path/filepath"
	"testing"
	"time"
)

// A read names its asker, the user the context carries, for the order logd gives the disk search's turn in
// (A-3974, A-4280); a context that names no one is the box's own, system. The control: a request that is not a
// read names no asker, so the field read here is the one Read sets.
func TestAReadNamesItsAsker(t *testing.T) {
	path := filepath.Join(t.TempDir(), "l.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Skipf("no unix sockets here: %v", err)
	}
	defer ln.Close()
	got := make(chan Request, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				r := bufio.NewReader(c)
				for {
					line, err := r.ReadBytes('\n')
					if err != nil {
						return
					}
					var req Request
					_ = json.Unmarshal(line, &req)
					got <- req
					fmt.Fprintf(c, "{\"id\":%d}\n", req.ID)
				}
			}()
		}
	}()
	cl := &Client{Path: path, Timeout: 5 * time.Second, Pool: 4}
	next := func() Request {
		select {
		case r := <-got:
			return r
		case <-time.After(5 * time.Second):
			t.Fatal("no request")
		}
		return Request{}
	}
	if _, err := cl.Read(WithUser(context.Background(), "alice"), Filter{Limit: 5}); err != nil {
		t.Fatal(err)
	}
	if r := next(); r.Op != "read" || r.Asker != "alice" {
		t.Errorf("alice's read sent op %q asker %q", r.Op, r.Asker)
	}
	if _, err := cl.Read(context.Background(), Filter{}); err != nil {
		t.Fatal(err)
	}
	if r := next(); r.Asker != "system" {
		t.Errorf("the box's own read sent asker %q", r.Asker)
	}
	if _, err := cl.Status(WithUser(context.Background(), "alice")); err == nil {
		t.Log("status answered")
	}
	if r := next(); r.Op != "status" || r.Asker != "" {
		t.Errorf("control: a status request sent asker %q", r.Asker)
	}
	// The hand-written encoder writes it as encoding/json does.
	b, _ := marshalRequest(nil, &Request{ID: 3, Op: "act", Asker: "bob"})
	want, _ := json.Marshal(&Request{ID: 3, Op: "act", Asker: "bob"})
	if string(b) != string(want) {
		t.Errorf("appendRequest wrote %s, encoding/json %s", b, want)
	}
}
