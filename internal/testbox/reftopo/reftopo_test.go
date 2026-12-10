package reftopo

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// The lines for a lab run on a real box (M8's exit, on an image): FLINTWALL_REFTOPO_OUT names a file the lines are
// written to as JSON, with fresh keys and the given passwords, and FLINTWALL_REFTOPO_SSH_FROM adds the lab's
// management networks to the SSH service's allowed-from, so the lab keeps its way in; the CLI run and the web
// interface's run of one lab pass are given the same file. Skipped without it.
func TestWriteLinesForALab(t *testing.T) {
	out := os.Getenv("FLINTWALL_REFTOPO_OUT")
	if out == "" {
		t.Skip("writes the lines for a lab run with FLINTWALL_REFTOPO_OUT=<file>")
	}
	gen := func() (string, string) {
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(k.Bytes()), base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
	}
	var k Keys
	k.WG0, _ = gen()
	k.WG1, _ = gen()
	_, k.SitePub = gen()
	_, k.PhonePub = gen()
	_, k.LaptopPub = gen()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sp, _ := ssh.NewPublicKey(pub)
	lines := Lines(k, "Lab-0123456789abcdef", "Lab-fedcba9876543210", strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp)))+" alice")
	if from := os.Getenv("FLINTWALL_REFTOPO_SSH_FROM"); from != "" {
		for i, l := range lines {
			if strings.HasPrefix(l, "/system/service/ssh set ") {
				lines[i] = strings.Replace(l, "allowed-from=192.0.2.16/28,2001:db8:11::/64", "allowed-from=192.0.2.16/28,2001:db8:11::/64,"+from, 1)
			}
		}
	}
	// A box's own ports, in the order of Ports, for an image whose kernel has no veth: each Ethernet row is the
	// port by its kernel name, renamed to the topology's (name=), so everything after reads as it does on veths.
	if ports := os.Getenv("FLINTWALL_REFTOPO_PORTS"); ports != "" {
		real := strings.Split(ports, ",")
		if len(real) != len(Ports) {
			t.Fatalf("FLINTWALL_REFTOPO_PORTS names %d ports, the topology has %d", len(real), len(Ports))
		}
		for i, l := range lines {
			for j, p := range Ports {
				if l == "/interface/ethernet add default-name="+p {
					lines[i] = "/interface/ethernet add default-name=" + real[j] + " name=" + p
				}
				if strings.HasPrefix(l, "/interface/ethernet set "+p+" ") {
					lines[i] = strings.Replace(l, " set "+p+" ", " set "+real[j]+" ", 1)
				}
			}
		}
	}
	data, _ := json.MarshalIndent(lines, "", " ")
	if err := os.WriteFile(out, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// The lines name every port before using it, and every zone's interface is a port, a bond, a bridge, a VLAN or a
// tunnel the lines make.
func TestLinesMakeWhatTheyUse(t *testing.T) {
	text := strings.Join(Lines(Keys{}, "a", "b", "c"), "\n")
	for _, z := range Zones {
		if !strings.Contains(text+"\n", "default-name="+z.Dev+"\n") && !strings.Contains(text, "name="+z.Dev+" ") && !strings.Contains(text+"\n", "name="+z.Dev+"\n") {
			t.Errorf("zone %s's %s is not made by the lines", z.Zone, z.Dev)
		}
	}
	if !strings.HasSuffix(text, "/confirm") {
		t.Error("the lines do not end with the confirm")
	}
}
