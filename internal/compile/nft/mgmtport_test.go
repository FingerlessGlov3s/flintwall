package nft

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// The ssh management row follows /system/service/ssh port: what sshd listens on is what the
// firewall lets in, on both families, and 22 is the default.
func TestSSHManagementFollowsItsPort(t *testing.T) {
	zones := map[string][]map[string]any{fw.ZonePath: {{"name": "MGMT", "interfaces": []string{"eth0"}, "management": []string{"ssh"}}}}
	def := compile(t, zones).Text()
	if !strings.Contains(def, "tcp dport 22 ") {
		t.Fatalf("the default isn't 22:\n%s", def)
	}
	withPorts := func(ports ...any) func(*Input) {
		return func(in *Input) {
			o := in.E.Registry.Object("/system/service/ssh")
			v, err := o.Field("port").Type.Normalize(ports)
			if err != nil {
				t.Fatal(err)
			}
			b := in.E.Config.Edit()
			b.Put("/system/service/ssh", schema.NewRow(schema.SingletonID, "").With("port", v))
			in.E.Config = b.Done()
		}
	}
	one := compile(t, zones, withPorts(2222)).Text()
	if !strings.Contains(one, "tcp dport 2222 ") || strings.Contains(one, "tcp dport 22 ") {
		t.Errorf("port 2222:\n%s", one)
	}
	two := compile(t, zones, withPorts(22, 2222)).Text()
	if !strings.Contains(two, "tcp dport { 22, 2222 } ") {
		t.Errorf("two ports:\n%s", two)
	}
}
