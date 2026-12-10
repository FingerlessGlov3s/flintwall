package logging

import (
	"testing"
	"time"

	"flintwall.org/flintwall/internal/logd"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
)

// Every key a /log row carries is a field the view declares, and every value fits its type: the core
// logs at error severity a status value that does not, and drops it from the page. The entries cover a
// sender with a uid and a pid (root's uid is 0, which is a value), one with neither, and a kernel line.
// The control is the check refusing a value of the wrong kind and a key nobody declared.
func TestLogRowsFitTheViewsDeclaredTypes(t *testing.T) {
	declared := map[string]schema.Type{}
	for _, f := range system.Log.Status {
		declared[f.Name] = f.Type
	}
	zero, user := 0, 3000
	for name, e := range map[string]logd.Entry{
		"root":    {ID: 1, Time: time.Unix(1, 0), Source: "syslog", Topic: "system", Severity: logd.Info, Program: "sshd", PID: 4242, UID: &zero, Message: "m"},
		"addon":   {ID: 2, Time: time.Unix(2, 0), Source: "syslog", Topic: "addon", Severity: logd.Warning, Program: "a", PID: 7, UID: &user, Message: "m", Fields: logd.Fields{{K: "k", V: "v"}}},
		"neither": {ID: 3, Time: time.Unix(3, 0), Source: "kernel", Topic: "system", Severity: logd.Err, Message: "m"},
	} {
		for k, v := range Row(e) {
			if k == "id" {
				continue
			}
			ty, ok := declared[k]
			if !ok {
				t.Errorf("%s: %s is not declared by /log", name, k)
				continue
			}
			if err := schema.CheckStatusValue(ty, v); err != nil {
				t.Errorf("%s: %s = %v: %v", name, k, v, err)
			}
		}
	}
	if err := schema.CheckStatusValue(declared["pid"], "x"); err == nil {
		t.Error("control: text passes as a pid")
	}
	if declared["nothing"] != nil {
		t.Error("control: an undeclared key is found")
	}
}
