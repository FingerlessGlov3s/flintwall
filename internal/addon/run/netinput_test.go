package run

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/addon/manifest"
	"flintwall.org/flintwall/internal/addon/sandbox"
)

// The real packages' manifests give the sandbox what they ask for and nothing else (A-780): the
// bound-ICMP test addon asks for bind-to-device, port-mapping listens for multicast groups, and
// vpn-manager and ddns ask for neither, the controls that a grant isn't given to all.
func TestNetInputFromManifests(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	cases := []struct {
		path string
		want sandbox.Sockopts
		ping bool
	}{
		{"test/addon/boundicmp/manifest.json", sandbox.Sockopts{BindToDevice: true}, true},
		{"addons/port-mapping/manifest.json", sandbox.Sockopts{MulticastIf: true}, false},
		{"addons/vpn-manager/manifest.json", sandbox.Sockopts{}, false},
		{"addons/ddns/manifest.json", sandbox.Sockopts{}, false},
	}
	for _, c := range cases {
		b, err := os.ReadFile(filepath.Join(root, c.path))
		if err != nil {
			t.Fatal(err)
		}
		m, err := manifest.Parse(b)
		if err != nil {
			t.Fatalf("%s: %v", c.path, err)
		}
		in := NetInput(m, 2999)
		if in.Sockopts != c.want {
			t.Errorf("%s: sockopts %+v, want %+v", c.path, in.Sockopts, c.want)
		}
		if (in.PingGID == 2999) != c.ping {
			t.Errorf("%s: ping group %d", c.path, in.PingGID)
		}
		// What reaches fw-addon-run is the spec, so the grant has to survive Build.
		in.Name, in.UID, in.Process = m.Name, sandbox.FirstUID, "bin/x86_64/x"
		s, err := sandbox.Build(in)
		if err != nil {
			t.Fatal(err)
		}
		if s.Sockopts != c.want {
			t.Errorf("%s: the spec's sockopts %+v, want %+v", c.path, s.Sockopts, c.want)
		}
	}
	// port-mapping's TCP listen is bound by Landlock; its UDP ones aren't Landlock's.
	b, _ := os.ReadFile(filepath.Join(root, "addons/port-mapping/manifest.json"))
	m, _ := manifest.Parse(b)
	if in := NetInput(m, 0); !slices.Equal(in.Listen, []sandbox.PortRule{{Port: 5000, Bind: true}}) || !slices.Equal(in.Outbound, []string{"tcp/any", "tcp/53"}) {
		t.Errorf("port-mapping: listen %+v, outbound %v", in.Listen, in.Outbound)
	}
}

// A-815: a manifest's host-metrics reaches the spec as the six files under /proc; the same manifest
// without it, the control, has no /proc at all. Each in-repo addon's manifest asks for none.
func TestHostMetricsFromTheManifest(t *testing.T) {
	const man = `{"name":"metricsx","version":"1.0.0","api-version":1,"publisher":"flintwall","description":"Test",
"processes":[{"name":"main","binary":"bin/x86_64/metricsx"}],"capabilities":{%s}}`
	proc := func(caps string) []string {
		t.Helper()
		m, err := manifest.Parse([]byte(fmt.Sprintf(man, caps)))
		if err != nil {
			t.Fatal(err)
		}
		in := NetInput(m, 0)
		in.Name, in.UID, in.Process = m.Name, sandbox.FirstUID, "bin/x86_64/x"
		s, err := sandbox.Build(in)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, mt := range s.Mounts {
			if mt.Target == "/proc" || strings.HasPrefix(mt.Target, "/proc/") {
				out = append(out, mt.Target)
			}
		}
		slices.Sort(out)
		return out
	}
	want := []string{"/proc/diskstats", "/proc/loadavg", "/proc/meminfo", "/proc/net/dev", "/proc/stat", "/proc/uptime"}
	if got := proc(`"host-metrics":true`); !slices.Equal(got, want) {
		t.Errorf("with host-metrics, /proc shows %v, want %v", got, want)
	}
	if got := proc(``); len(got) != 0 {
		t.Errorf("without host-metrics, /proc shows %v", got)
	}
	root := filepath.Join("..", "..", "..")
	for _, p := range []string{"addons/ddns/manifest.json", "addons/port-mapping/manifest.json", "addons/vpn-manager/manifest.json", "test/addon/boundicmp/manifest.json"} {
		b, err := os.ReadFile(filepath.Join(root, p))
		if err != nil {
			t.Fatal(err)
		}
		m, err := manifest.Parse(b)
		if err != nil {
			t.Fatal(err)
		}
		if NetInput(m, 0).HostMetrics {
			t.Errorf("%s: given host-metrics it doesn't ask for", p)
		}
	}
}

// S-10 (A-798): the resolver's TCP port, and a local TCP port the manifest asks for, are Landlock
// connect rules too, as the nft chain already allows them on the box; a port it doesn't ask for
// isn't (the control).
func TestNetInputReachesTheBoxResolverOverTCP(t *testing.T) {
	const man = `{"name":"dnsx","version":"1.0.0","api-version":1,"publisher":"flintwall","description":"Test",
"processes":[{"name":"main","binary":"bin/x86_64/dnsx"}],
"capabilities":{"network":{"outbound":[{"ports":["tcp/443"],"why":"api"}],"local":["tcp/8053","udp/5353"]}}}`
	m, err := manifest.Parse([]byte(man))
	if err != nil {
		t.Fatal(err)
	}
	in := NetInput(m, 0)
	in.Name, in.UID, in.Process = m.Name, sandbox.FirstUID, "bin/x86_64/x"
	s, err := sandbox.Build(in)
	if err != nil {
		t.Fatal(err)
	}
	connect := map[uint16]bool{}
	for _, p := range s.Ports {
		if !p.Bind {
			connect[p.Port] = true
		}
	}
	if !connect[53] || !connect[8053] || !connect[443] || connect[5353] || connect[80] || s.AnyTCPConnect {
		t.Errorf("connect rules %v, any %v", connect, s.AnyTCPConnect)
	}
}
