package dhcpd

import "testing"

// A lease count from Kea's account is held to what a message can carry, IPv4 and IPv6 alike
// A count of two billion makes no loop of two billion turns; a normal count is read.
func TestHookCountIsBounded(t *testing.T) {
	env := map[string]string{"LEASES4_SIZE": "2000000000", "LEASES6_SIZE": "3", "DELETED_LEASES6_SIZE": "-4"}
	for i := 0; i < 10; i++ {
		env["K"+string(rune('a'+i))] = "x"
	}
	if got := hookCount(env, "LEASES4_SIZE"); got != len(env) {
		t.Errorf("a huge count: %d", got)
	}
	if got := hookCount(env, "LEASES6_SIZE"); got != 3 {
		t.Errorf("control, a normal count: %d", got)
	}
	if got := hookCount(env, "DELETED_LEASES6_SIZE"); got != 0 {
		t.Errorf("a negative count: %d", got)
	}
	big := map[string]string{"LEASES4_SIZE": "2000000000"}
	for i := 0; i < 5000; i++ {
		big[string(rune(0x4e00+i))] = "x"
	}
	if got := hookCount(big, "LEASES4_SIZE"); got != MaxHookLeases {
		t.Errorf("the cap: %d", got)
	}
}
