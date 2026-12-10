package fw

import (
	"slices"
	"testing"
)

// A packet path's set is never compared (planData and verify skip it), so Actual must not spend an nft
// run serialising it. What the kernel's listing says decides, not the name's prefix.
func TestActualDoesNotReadPacketPathSets(t *testing.T) {
	listing := "table inet flintwall {\n" +
		"\tset pcl_WAN.LAN_10_32_65536_v4 {\n\t\ttype ipv4_addr\n\t\tsize 65536\n\t\tflags dynamic\n\t}\n" +
		"\tset pcl_WAN.LAN_10_128_65536_v6 {\n\t\ttype ipv6_addr\n\t\tsize 65536\n\t\tflags dynamic\n\t}\n" +
		"\tset pclo_WAN.LAN_v4 {\n\t\ttype ipv4_addr\n\t\tsize 4096\n\t\tflags dynamic,timeout\n\t\ttimeout 1m\n\t}\n" +
		"\tset pcro_WAN.LAN_v6 {\n\t\ttype ipv6_addr\n\t\tsize 4096\n\t\tflags timeout,dynamic\n\t\ttimeout 1m\n\t}\n" +
		"\tset s_lan_v4 {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t}\n" +
		"\tset s_lan_v6 {\n\t\ttype ipv6_addr\n\t\tflags interval\n\t}\n" +
		"}\n"
	a := &Actual{Chains: map[string]tableBlock{}, Sets: map[string]tableBlock{}, Counters: map[string]bool{}}
	parseListing(listing, a)
	static, _ := classifySets(a.Sets, nil)
	slices.Sort(static)
	// Independent expectation: only the two interval (static) sets are read.
	want := []string{"s_lan_v4", "s_lan_v6"}
	if !slices.Equal(static, want) {
		t.Fatalf("read %v, want %v", static, want)
	}
}
