//go:build linux

package nettest

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// A second MCP client's check, outside the test: this stands the real stack up exactly as
// TestMCPOnTheRealStack does (real flintwalld, real flintwall-web, API service with mcp on, a read-only and a
// full token), and then holds it for FW_REAL_MCPHOLD seconds (or until the file stop appears) so a client
// that is not the SDK's can be pointed at it from outside, through a forward into the management host's
// namespace. It asserts only what it needs to be a valid target (the endpoint answers with each token) and
// writes what the client needs to /root/mcphold: info.json (namespace, gateway addresses, port) and one file
// per token, mode 0600. The tokens are for this run only: they die with the box. Nothing here is a result;
// the client's behaviour is recorded by whoever drives it.
func TestMCPHold(t *testing.T) {
	secs, _ := strconv.Atoi(os.Getenv("FW_REAL_MCPHOLD"))
	if secs <= 0 {
		t.Skip("a measurement: set FW_REAL_MCPHOLD=<seconds> to hold a box for an outside MCP client")
	}
	dir := "/root/mcphold"
	os.RemoveAll(dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	var full, ro apiToken
	r := newWebRig(t, func(x *Tx, r *webRig) {
		from := []string{"10.0.0.0/8", "2001:db8::/32"}
		full = addToken(x, obj{"name": "full", "user": "alice", "scope": []string{"/:read,write"}, "permissions": []string{"commit"}, "allowed-from": from, "expires": "1d"})
		ro = addToken(x, obj{"name": "ro", "user": "alice", "scope": []string{"/:read"}, "allowed-from": from, "expires": "1d"})
		x.Add("/interface/loopback", obj{"name": "mcp0"})
		x.Set("/firewall/zone", r.ids["MGMT"], obj{"management": []string{"ssh", "web", "api"}})
		// The client reaches the box through a forward on the VM's loopback, so its Host is 127.0.0.1.
		x.Set("/system/service/api", "", obj{"disabled": false, "force": true, "port": apiPort, "mcp": true})
		x.Set("/system/service/web", "", obj{"allowed-hosts": []string{"127.0.0.1", "localhost"}})
	})
	b := r.b
	eventually(t, 60*time.Second, "the API service is running with mcp on", func() bool {
		c, _ := mcpList(r.mgmt, ipv4, full.value)
		return c == "200"
	})
	if c, names := mcpList(r.mgmt, ipv4, ro.value); c != "200" || len(names) == 0 {
		t.Fatalf("the read-only token cannot list: %s %v", c, names)
	}
	_ = b
	write := func(name string, data []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	info, _ := json.Marshal(map[string]any{"ns": r.mgmt.ns.Name, "gw4": r.mgmt.gw4, "gw6": r.mgmt.gw6, "port": apiPort})
	write("full.token", []byte(full.value))
	write("ro.token", []byte(ro.value))
	write("info.json", info)
	t.Logf("holding the box for %d s: client files in %s (stop: touch %s/stop)", secs, dir, dir)
	deadline := time.Now().Add(time.Duration(secs) * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(filepath.Join(dir, "stop")); err == nil {
			break
		}
		time.Sleep(time.Second)
	}
	os.RemoveAll(dir)
	fmt.Println("hold over; tokens removed")
}
