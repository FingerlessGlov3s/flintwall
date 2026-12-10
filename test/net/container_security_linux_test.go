//go:build linux

package nettest

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// ctsrcDrops reads how many packets a host end's source check dropped, from the named counter in the
// kernel.
func ctsrcDrops(t testing.TB, l *ctLab, hostEnd string) int {
	t.Helper()
	return nftCounter(t, l.b.NS, "ctsrc_"+hostEnd)
}

// bridgeMAC is the box's end of the container network, which a forged frame is addressed to.
func bridgeMAC(t testing.TB, l *ctLab, br string) string {
	t.Helper()
	m, _ := l.b.NS.LinkJSON(br)["address"].(string)
	if m == "" {
		t.Fatalf("no MAC on %s", br)
	}
	return m
}

// TestContainerSourceCheck is T-CT-7: a container with CAP_NET_RAW that sends echo requests from an
// address that isn't its own has them dropped by the host end's source check and counted, on both
// families, and they never reach the bridge. The same container's own address passes and is seen on
// the bridge, which is the control for both the count and the capture.
func TestContainerSourceCheck(t *testing.T) {
	l := newCTLab(t)
	ids := l.up(map[string]obj{"t1": l.toolRow("t1", nil)}, nil)
	mac := bridgeMAC(t, l, "ctnet-apps")
	const n = 6
	for _, f := range both {
		own := f.pick("192.0.2.10", "2001:db8:1::10")
		forged := f.pick("192.0.2.99", "2001:db8:1::99")
		gw := f.pick(ctAppsGW4, ctAppsGW6)
		verb := f.pick("ping4", "ping6")
		send := func(src string) {
			t.Helper()
			for i := 0; i < n; i++ {
				if out, err := l.exec(ids["t1"], "/usr/local/bin/rawsend", "-i", "eth0", "-m", mac, verb, src, gw); err != nil {
					t.Fatalf("%s: rawsend from %s: %v\n%s", f.name, src, err, out)
				}
				time.Sleep(50 * time.Millisecond)
			}
		}
		// The forged ones: counted by the check, absent on the bridge.
		before := ctsrcDrops(t, l, "ct1")
		stop := capText(t, l.b.NS, "ctnet-apps", f.pick("icmp", "icmp6")+" and src "+forged)
		// On the host end the capture sees the frames as they arrive, before the check: the count
		// of what was sent, read from the wire and not from the tool.
		stopEnd := capText(t, l.b.NS, "ct1", f.pick("icmp", "icmp6")+" and src "+forged)
		send(forged)
		seen := strings.Count(stop(), forged+" >")
		sent := strings.Count(stopEnd(), forged+" >")
		after := ctsrcDrops(t, l, "ct1")
		if sent < n {
			t.Fatalf("%s: only %d forged echo requests reached the host end, of at least %d sent", f.name, sent, n)
		}
		if after-before != sent {
			t.Errorf("%s: %d forged echo requests counted as dropped, %d reached the host end", f.name, after-before, sent)
		}
		if seen != 0 {
			t.Errorf("%s: %d forged echo requests reached the bridge", f.name, seen)
		}
		// The container's own address: not dropped, and on the bridge.
		before = ctsrcDrops(t, l, "ct1")
		stop = capText(t, l.b.NS, "ctnet-apps", f.pick("icmp", "icmp6")+" and src "+own)
		send(own)
		seen = strings.Count(stop(), own+" >")
		after = ctsrcDrops(t, l, "ct1")
		if after != before {
			t.Errorf("%s: control: its own address was counted as dropped (%d)", f.name, after-before)
		}
		if seen < n {
			t.Errorf("%s: control: only %d of %d echo requests from its own address reached the bridge", f.name, seen, n)
		}
	}
}

// TestContainerSecretsStayOut is T-CT-8: a secret given to a container with delivery=file is in no
// process environment, no export, no history and no file under the core's state, and is read from a
// file in the container; with delivery=env it is in the environment, which is the control.
func TestContainerSecretsStayOut(t *testing.T) {
	l := newCTLab(t)
	ids := l.up(map[string]obj{"t1": l.toolRow("t1", nil)}, nil)
	const fileSecret = "net-test-file-secret-7QxZ"
	const envSecret = "net-test-env-secret-9LmK"
	x := l.b.Begin()
	x.Add("/container/env", obj{"container": ids["t1"], "name": "API_TOKEN", "secret": fileSecret, "delivery": "file"})
	x.Add("/container/env", obj{"container": ids["t1"], "name": "OTHER_KEY", "secret": envSecret, "delivery": "env"})
	x.commitAcked()
	// An env row restarts the container.
	var pid string
	eventually(t, 90*time.Second, "the container runs again with its environment", func() bool {
		st := l.cstatus(ids["t1"])
		pid = fmt.Sprint(st["pid"])
		if st["state"] != "running" || pid == "" || pid == "<nil>" || pid == "0" {
			return false
		}
		b, _ := os.ReadFile("/proc/" + pid + "/environ")
		return strings.Contains(string(b), "API_TOKEN_FILE=")
	})
	environ, err := os.ReadFile("/proc/" + pid + "/environ")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(environ), fileSecret) {
		t.Errorf("the file-delivered secret is in the environment")
	}
	if !strings.Contains(string(environ), "OTHER_KEY="+envSecret) {
		t.Errorf("control: the env-delivered secret isn't in the environment: %q", environ)
	}
	// The control for the file: the container reads it from where the variable says.
	out, err := l.exec(ids["t1"], "/bin/sh", "-c", `cat "$API_TOKEN_FILE"`)
	if err != nil || strings.TrimSpace(out) != fileSecret {
		t.Errorf("control: the secret isn't in the file the container is told: %v %q", err, out)
	}
	// Nowhere the operator or the disk can see it.
	for _, p := range []string{"/rest/export", "/rest/history"} {
		code, data := l.b.do("GET", p, "", nil)
		if code != 200 {
			t.Errorf("GET %s: %d", p, code)
		}
		for _, s := range []string{fileSecret, envSecret} {
			if strings.Contains(string(data), s) {
				t.Errorf("%s holds the secret %q", p, s)
			}
		}
	}
	for _, s := range []string{fileSecret, envSecret} {
		if l.b.onDisk(s) {
			t.Errorf("the secret %q is in a file under the core's state", s)
		}
	}
	var st map[string]any
	data, _ := json.Marshal(l.b.Rows("/rest/container/env"))
	json.Unmarshal(data, &st)
	if strings.Contains(string(data), fileSecret) || strings.Contains(string(data), envSecret) {
		t.Errorf("reading the env rows shows a secret: %s", data)
	}
}
