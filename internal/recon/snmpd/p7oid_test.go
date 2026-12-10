package snmpd

import (
	"strings"
	"testing"
)

// The alarm trap is under the documentation enterprise number, and not on the temperature object's
// branch. The variables are four strings under it.
func TestAlarmTrapIsUnderTheDocumentationNumber(t *testing.T) {
	if !strings.HasPrefix(AlarmOID, ".1.3.6.1.4.1.32473.") || strings.HasPrefix(AlarmOID, ".1.3.6.1.4.1.32473.1.1") {
		t.Errorf("the alarm trap is %s", AlarmOID)
	}
	argv := TrapArgv(TrapTarget{Host: "[2001:db8::10]"}, nil, "", AlarmEvent{Kind: "x", Severity: "warning", Detail: "d", Raised: true})
	n := 0
	for _, a := range argv {
		if strings.HasPrefix(a, AlarmOID+".") {
			n++
		}
	}
	if n != 4 {
		t.Errorf("%d variables in %v", n, argv)
	}
}
