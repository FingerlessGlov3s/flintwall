package fw

import (
	"reflect"
	"testing"
)

// A-821: who's over, from nft's JSON listing of a pair's view set, in nft 1.1.6's shape (each
// element with a counter and the time left of its timeout), the most refused first, a prefix with
// its length. The control is an empty set, which lists no one.
func TestOverSourcesReadsTheView(t *testing.T) {
	full := `{"nftables": [{"metainfo": {"version": "1.1.6", "json_schema_version": 1}}, {"set": {"family": "inet", "name": "pclo_WAN.LAN_v6", "table": "flintwall", "type": "ipv6_addr", "handle": 9, "size": 4096, "flags": ["timeout", "dynamic"], "timeout": 60, "elem": [{"elem": {"val": "2001:db8:1002::", "timeout": 60, "expires": 57, "counter": {"packets": 4, "bytes": 320}}}, {"elem": {"val": "2001:db8:2002::", "timeout": 60, "expires": 41.2, "counter": {"packets": 12, "bytes": 960}}}]}}]}`
	got := overSources(full, 60, "/64")
	want := []string{"2001:db8:2002::/64: 12 refused, last 19s ago", "2001:db8:1002::/64: 4 refused, last 3s ago"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	v4 := `{"nftables": [{"set": {"name": "pclo_WAN.LAN_v4", "elem": [{"elem": {"val": "198.51.100.7", "timeout": 60, "expires": 60, "counter": {"packets": 2, "bytes": 120}}}]}}]}`
	if got := overSources(v4, 60, prefixSuffix(4, 32)); !reflect.DeepEqual(got, []string{"198.51.100.7: 2 refused, last 0s ago"}) {
		t.Errorf("IPv4: %q", got)
	}
	empty := `{"nftables": [{"set": {"name": "pclo_WAN.LAN_v4", "size": 4096, "flags": ["timeout", "dynamic"], "timeout": 60}}]}`
	if got := overSources(empty, 60, ""); len(got) != 0 {
		t.Errorf("an empty set: %q", got)
	}
}
