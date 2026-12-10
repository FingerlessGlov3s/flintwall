package ctl

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A request's Wait outlasts the client's own timeout: on the lab the core gave up on a pull after
// 30 s while the manager went on. The control: the same slow answer without Wait times out.
func TestWaitOutlastsTheTimeout(t *testing.T) {
	dir, err := os.MkdirTemp("", "ctl")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	p := filepath.Join(dir, "m.sock")
	l, err := net.Listen("unix", p)
	if err != nil {
		t.Skip("no unix sockets here:", err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var r Request
				json.NewDecoder(c).Decode(&r)
				time.Sleep(400 * time.Millisecond)
				json.NewEncoder(c).Encode(Response{OK: true})
			}()
		}
	}()
	c := Client{Path: p, Timeout: 100 * time.Millisecond}
	if _, err := c.Call(Request{Op: "pull"}); err == nil {
		t.Fatal("control: a slow answer came within the client's timeout")
	}
	if _, err := c.Call(Request{Op: "pull", Wait: 2 * time.Second}); err != nil {
		t.Errorf("a request with Wait: %v", err)
	}
}
