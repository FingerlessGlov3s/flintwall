package web_test

import (
	"context"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/testbox/netlabsmall"
)

// The network lab's small fixture (test/netlab, A-4700) commits on a box with the product's whole schema, its
// warnings acknowledged and nothing else raised, and its export holds what the lines made. The control: the same
// lines with the acknowledgement of W-FW-73 taken out are refused, so the commit really is checked here.
func TestNetlabSmallCommits(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	const user, pw = "topo", "Pw-webui-0123456789ab"
	o := netlabsmall.Options{AlicePW: "Lab-0123456789abcdef", BobPW: "Lab-fedcba9876543210", CarolPW: "Lab-abcdef0123456789",
		WebAllowedHosts: []string{"203.0.113.241"}}
	lines := netlabsmall.Lines(o)
	box := startTopoBox(t, ctx, user, pw)
	if out, code := box.script(t, strings.Join(lines, "\n")+"\n"); code != 0 {
		t.Fatalf("the fixture through the CLI: exit %d\n%s", code, out)
	}
	export := box.export(t)
	for _, want := range []string{"name=netlab-box", "color=pink", "type=nested", "type=geoip", "action=masquerade",
		"to-addresses=192.0.2.194", "name=carol", "mac-address=02:00:5e:10:00:0a", "name=iot-nas-reject"} {
		if !strings.Contains(export, want) {
			t.Errorf("the export has no %q", want)
		}
	}
	if t.Failed() {
		t.Logf("export:\n%s", export)
	}

	ctl := append([]string(nil), lines...)
	for i, l := range ctl {
		if strings.HasPrefix(l, "/commit ") {
			ctl[i] = strings.Replace(l, ",W-FW-73", "", 1)
		}
	}
	ctlBox := startTopoBox(t, ctx, user, pw)
	if out, code := ctlBox.script(t, strings.Join(ctl, "\n")+"\n"); code == 0 || !strings.Contains(out, "W-FW-73") {
		t.Fatalf("control: the commit without its acknowledgement should be refused naming W-FW-73: exit %d\n%s", code, out)
	}
}
