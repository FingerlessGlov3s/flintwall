package all

import (
	"regexp"
	"testing"
)

// A number that names something is an id, not a gauge (R8-RUNNING-ID-1, A-4031). A client that sums or
// charts gauges would treat a session id or a process id as an amount. The walk holds every status field
// named like one (an id, a pid, a uid, an AS number, a ping's identifier, an ICMP type or code) that is a
// number to the id kind.
var statusNamesSomething = regexp.MustCompile(`(^|-)id$|(^|-)pid$|(^|-)uid$|(^|-)gid$|(^|-)as$|^icmp-(type|code)$`)

// T-STATUS-2.
func TestANumberThatNamesIsAnID(t *testing.T) {
	fields, keys := statusFieldKeys(t)
	ids, checked := 0, 0
	for _, k := range keys {
		f := fields[k]
		if !statusNamesSomething.MatchString(f.Name) {
			continue
		}
		m := f.Type.Meta()
		switch m.Kind {
		case "id":
			ids++
		case "gauge", "counter", "int":
			checked++
			t.Errorf("%s is a %s and is named like something that names a thing: declare it schema.ID", k, m.Kind)
		}
	}
	if ids < 25 {
		t.Errorf("only %d id fields found: the walk has stopped reading them", ids)
	}
	_ = checked
}
