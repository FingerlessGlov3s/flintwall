package dns

import (
	"context"
	"strings"
	"testing"

	dnss "flintwall.org/flintwall/internal/schema/dns"
)

// A core with no unbound says so in /ip/dns's status while enabled=yes (A-776), and plans nothing.
// The control: with enabled=no it says disabled, as the real subsystem does.
func TestNotRunSaysSo(t *testing.T) {
	n := NotRun{Why: "this core was started without --dns-dir"}
	for _, tc := range []struct {
		rows map[string][]map[string]any
		want string
	}{
		{map[string][]map[string]any{}, "not run: this core was started without --dns-dir"},
		{map[string][]map[string]any{dnss.Path: {{"disabled": true}}}, "disabled"},
	} {
		e := effOf(t, tc.rows)
		rows := e.Rows(dnss.Path)
		if len(rows) == 0 {
			t.Fatal("no /ip/dns row")
		}
		st, err := n.Status(context.Background(), rows[0])
		if err != nil || !strings.HasPrefix(st["state"].(string), tc.want) {
			t.Errorf("state %v, %v; want %q", st["state"], err, tc.want)
		}
		d, _ := n.Desired(e)
		a, _ := n.Actual(context.Background())
		if ops := n.Plan(d, a); len(ops) != 0 {
			t.Errorf("planned %v", ops)
		}
	}
}
