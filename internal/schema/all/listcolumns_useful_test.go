package all

import (
	"strings"
	"testing"
)

// The lists a person opens most show what they come for (A-5000): the link and real speed of a port, whether a user
// is locked or has logged in, a certificate's state and end, both families of an alias, an alarm's sentence without
// its raw id or its path twice. The expectations are written here from what a reader needs, not from the table.
func TestUsefulDefaultColumns(t *testing.T) {
	reg, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]struct{ has, not []string }{
		"/interface/ethernet":  {[]string{"status:status", "status:rate"}, nil},
		"/system/user":         {[]string{"status:last-logged-in", "status:totp", "status:failed-logins"}, []string{"inactivity-timeout", "inactivity-policy"}},
		"/system/certificate":  {[]string{"status:state", "status:invalid-after"}, nil},
		"/ipv6/address":        {[]string{"status:effective-network", "comment"}, []string{"advertise"}},
		"/firewall/alias-list": {[]string{"status:count-v4", "status:count-v6"}, nil},
		"/system/health":       {[]string{"status:severity", "status:cause", "status:since"}, []string{"status:id", "status:link", "status:changed"}},
	}
	for p, w := range want {
		o := reg.Object(p)
		if o == nil {
			t.Errorf("%s: no such object", p)
			continue
		}
		cols := "," + strings.Join(o.ListColumns, ",") + ","
		for _, c := range w.has {
			if !strings.Contains(cols, ","+c+",") {
				t.Errorf("%s: the default columns lack %s: %v", p, c, o.ListColumns)
			}
		}
		for _, c := range w.not {
			if strings.Contains(cols, ","+c+",") {
				t.Errorf("%s: the default columns still hold %s", p, c)
			}
		}
		if len(o.ListColumns) > 10 {
			t.Errorf("%s: %d default columns is too many to open on", p, len(o.ListColumns))
		}
	}
	// The control: the columns the alias list opened with before cannot pass the same check.
	old := "," + strings.Join([]string{"name", "type", "family", "status:count-v4", "comment"}, ",") + ","
	if strings.Contains(old, ",status:count-v6,") {
		t.Error("the check would pass the old alias columns")
	}
}
