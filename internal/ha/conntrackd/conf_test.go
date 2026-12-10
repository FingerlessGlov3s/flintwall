package conntrackd

import (
	"flag"
	"flintwall.org/flintwall/internal/schema"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/ha/hatest"
)

var update = flag.Bool("update", false, "rewrite the golden files")

var opts = Options{LockFile: "/run/flintwall/ha/conntrackd.lock", Socket: "/run/flintwall/ha/conntrackd.ctl", ConntrackMax: 262144}

func golden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		os.MkdirAll("testdata", 0o755)
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("%s differs from what's generated:\n%s", name, got)
	}
}

func v6Sync() hatest.Rows {
	return hatest.Pair().
		Set("/system/ha/sync", hatest.M{"local-address": "2001:db8:ff::1", "peer-address": "2001:db8:ff::2"}).
		With(hatest.Row{Path: "/ipv6/address", Fields: hatest.M{"interface": "sync0", "address": "2001:db8:ff::1/64"}})
}

func TestGolden(t *testing.T) {
	cases := []struct {
		name string
		rows hatest.Rows
	}{
		{"ftfw-ipv4.conf", hatest.Pair().With(
			hatest.Row{Path: "/firewall/helper", Fields: hatest.M{"name": "ftp", "type": "ftp"}},
			hatest.Row{Path: "/firewall/helper", Fields: hatest.M{"name": "voip", "type": "h323"}},
		).Set("/system/ha/sync", hatest.M{"send-buffer": "1M", "receive-buffer": "1M", "filter-state": []any{"established", "time-wait"}, "ignore-protocol": []any{"ipv6-icmp", "gre"}})},
		{"ftfw-ipv6.conf", v6Sync()},
		{"alarm-multicast.conf", hatest.Pair().Set("/system/ha/sync", hatest.M{"sync-mode": "alarm", "refresh-time": 15, "cache-timeout": 180, "transport": "multicast", "multicast-group": "225.0.0.50", "netlink-overrun-resync": "none", "scheduler": "fifo", "scheduler-priority": 50})},
		{"notrack-tcp.conf", hatest.Pair().Set("/system/ha/sync", hatest.M{"sync-mode": "notrack-replication", "transport": "tcp", "disable-internal-cache": true, "expectation-sync": "yes", "hash-limit": 1000, "hash-size": 500, "commit-timeout": 600, "startup-resync": false})},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if ps := c.rows.Problems(t); len(ps) != 0 {
				t.Fatalf("the golden config isn't valid: %v", ps)
			}
			golden(t, c.name, Render(c.rows.Effective(t), opts))
		})
	}
}

// The automatic list: loopback, this box's own addresses, the sync subnet, and never a VIP, on both
// families.
func TestIgnoreList(t *testing.T) {
	var got []string
	for _, p := range IgnoreList(v6Sync().Set("/system/ha/sync", hatest.M{"ignore-address": []any{"198.51.100.128/25"}}).Effective(t)) {
		got = append(got, p.String())
	}
	s := strings.Join(got, " ")
	for _, want := range []string{"127.0.0.1/32", "::1/128", "192.0.2.2/32", "2001:db8:1::2/128", "203.0.113.2/32", "198.51.100.0/30", "2001:db8:ff::/64", "198.51.100.128/25"} {
		if !strings.Contains(s, want) {
			t.Errorf("%s missing from %s", want, s)
		}
	}
	for _, vip := range []string{"192.0.2.1/", "203.0.113.1/", "2001:db8:1::1/", "fe80::1/"} {
		if strings.Contains(s, vip) {
			t.Errorf("the VIP %s is in the list: %s", vip, s)
		}
	}
	// An address that is also a VIP stays out, though /ip/address holds it.
	rows := hatest.Pair().With(hatest.Row{Path: "/ip/address", Fields: hatest.M{"interface": "lan0", "address": "192.0.2.1/24"}})
	for _, p := range IgnoreList(rows.Effective(t)) {
		if p.Addr().String() == "192.0.2.1" {
			t.Error("a configured address that's a VIP went in the list")
		}
	}
}

func TestEverySetting(t *testing.T) {
	cases := []struct {
		fields hatest.M
		want   string
	}{
		{hatest.M{"port": 3999}, "Port 3999"},
		{hatest.M{"checksum": false}, "Checksum off"},
		{hatest.M{"commit-timeout": 900}, "CommitTimeout 900"},
		{hatest.M{"purge-timeout": 120}, "PurgeTimeout 120"},
		{hatest.M{"startup-resync": false}, "StartupResync off"},
		{hatest.M{"tcp-window-tracking": true}, "TCPWindowTracking On"},
		{hatest.M{"disable-external-cache": true}, "DisableExternalCache On"},
		{hatest.M{"resend-queue-size": 5000}, "ResendQueueSize 5000"},
		{hatest.M{"ack-window": 50}, "ACKWindowSize 50"},
		{hatest.M{"send-buffer": "2M"}, "SndSocketBuffer 2097152"},
		{hatest.M{"receive-buffer": "2M"}, "RcvSocketBuffer 2097152"},
		{hatest.M{"hash-size": 1234}, "HashSize 1234"},
		{hatest.M{"hash-limit": 4321}, "HashLimit 4321"},
		{hatest.M{"netlink-buffer": "4M"}, "NetlinkBufferSize 4194304"},
		{hatest.M{"netlink-buffer-max": "8M"}, "NetlinkBufferSizeMaxGrowth 8388608"},
		{hatest.M{"netlink-reliable": true}, "NetlinkEventsReliable On"},
		{hatest.M{"netlink-overrun-resync": 5}, "NetlinkOverrunResync 5"},
		{hatest.M{"event-iteration-limit": 7}, "EventIterationLimit 7"},
		{hatest.M{"scheduler": "fifo"}, "# scheduler fifo 99"},
		{hatest.M{"scheduler-priority": 10}, "# scheduler rr 10"},
		{hatest.M{"filter-location": "userspace"}, "Filter From Userspace"},
		{hatest.M{"ignore-protocol": []any{"udp"}}, "Protocol Ignore {\n\t\t\tUDP"},
		{hatest.M{"filter-state": []any{"syn-sent"}}, "SYN_SENT for TCP"},
		{hatest.M{"expectation-sync": "yes"}, "ExpectationSync On"},
		{hatest.M{"interface": "eth9"}, "Interface eth9"},
	}
	base := Render(hatest.Pair().Effective(t), opts)
	for _, c := range cases {
		got := Render(hatest.Pair().Set("/system/ha/sync", c.fields).Effective(t), opts)
		if !strings.Contains(got, c.want) {
			t.Errorf("%v: %q missing", c.fields, c.want)
		}
		if strings.Contains(base, c.want) {
			t.Errorf("%v: %q is there at the default too", c.fields, c.want)
		}
	}
	if !strings.Contains(base, "HashLimit 524288") {
		t.Error("HashLimit isn't twice the conntrack max by default")
	}
	if strings.Contains(base, "ExpectationSync") {
		t.Error("expectation-sync=auto with no helper wrote ExpectationSync")
	}
	if !strings.Contains(base, "IPv4_Destination_Address 198.51.100.2") || !strings.Contains(Render(v6Sync().Effective(t), opts), "IPv6_Destination_Address 2001:db8:ff::2") {
		t.Error("the destination keyword isn't the sync link's family")
	}
}

func TestDeterministic(t *testing.T) {
	if a, b := Render(hatest.Pair().Effective(t), opts), Render(hatest.Pair().Shuffled().Effective(t), opts); a != b {
		t.Error("row order changed the output")
	}
}

// The commit's count is only in conntrackd's log, so the core's file names one when asked to.
func TestLogFile(t *testing.T) {
	o := opts
	o.LogFile = "/run/flintwall/ha/conntrackd.log"
	if got := Render(hatest.Pair().Effective(t), o); !strings.Contains(got, "\tLogFile /run/flintwall/ha/conntrackd.log\n") || strings.Contains(got, "LogFile off") {
		t.Fatalf("with a log file:\n%s", got)
	}
	if got := Render(hatest.Pair().Effective(t), opts); !strings.Contains(got, "\tLogFile off\n") {
		t.Fatalf("without:\n%s", got)
	}
}

// A pool's row that has no piece yet holds only its host part: on the sync interface it would add
// ::/64 and ignore every flow. Control: the sync link's real subnet is still in the list.
func TestIgnoreListSkipsAWaitingPoolRow(t *testing.T) {
	rows := v6Sync().With(hatest.Row{Path: "/ipv6/address", Fields: hatest.M{"interface": "sync0", "address": "::7/64", "from-pool": "isp"}})
	var got []string
	for _, p := range IgnoreList(rows.Effective(t)) {
		got = append(got, p.String())
	}
	s := " " + strings.Join(got, " ") + " "
	if strings.Contains(s, " ::/64 ") || strings.Contains(s, " ::7/128 ") {
		t.Errorf("the waiting row's placeholder is in the list: %s", s)
	}
	if !strings.Contains(s, " 2001:db8:ff::/64 ") {
		t.Errorf("control: the sync subnet is missing: %s", s)
	}
}

// An address numbered from a prefix pool is not in the ignore list, before its piece arrives or after: the
// file is the same when a delegation arrives or changes, so conntrackd is not restarted for it, and the
// address is taken in at the next restart. The IPv4 and IPv6 rows that are configured are the control: they
// are in, and a configured address that changes does change the file.
func TestIgnoreListHoldsNoDelegatedAddress(t *testing.T) {
	rows := v6Sync().With(
		hatest.Row{Path: "/ipv6/address", Fields: hatest.M{"interface": "sync0", "address": "::53/64", "from-pool": "isp"}},
		hatest.Row{Path: "/ipv6/address", Fields: hatest.M{"interface": "lan0", "address": "::54/64", "from-pool": "isp"}},
	)
	e := rows.Effective(t)
	has := func(e *schema.Effective, want string) bool {
		for _, p := range IgnoreList(e) {
			if p.String() == want {
				return true
			}
		}
		return false
	}
	for _, bad := range []string{"::53/128", "::54/128", "::/64"} {
		if has(e, bad) {
			t.Errorf("a pool's row waiting for its piece is in the list as %s", bad)
		}
	}
	if !has(e, "2001:db8:ff::1/128") || !has(e, "192.0.2.2/32") || !has(e, "2001:db8:ff::/64") {
		t.Error("control: the configured rows and the sync subnet are missing")
	}
	before := Render(e, Options{})
	for _, r := range e.Rows("/ip/address") {
		if r.Get("from-pool").Str() == "isp" {
			key := schema.RowKey{Path: "/ip/address", ID: r.ID}
			addr := "2001:db8:5:1::54/64"
			if r.Get("interface").Str() == "sync0" {
				addr = "2001:db8:5:2::53/64"
			}
			v, err := e.Registry.Object("/ip/address").Field("address").Type.Normalize(addr)
			if err != nil {
				t.Fatal(err)
			}
			if e.Dynamic.Fields == nil {
				e.Dynamic = schema.Layer{Fields: map[schema.RowKey]map[string]schema.LayerValue{}}
			}
			e.Dynamic.Fields[key] = map[string]schema.LayerValue{"address": {Value: v, Owner: "pool"}}
		}
	}
	for _, bad := range []string{"2001:db8:5:1::54/128", "2001:db8:5:2::53/128", "2001:db8:5:2::/64"} {
		if has(e, bad) {
			t.Errorf("the piece arrived and %s is in the list", bad)
		}
	}
	if Render(e, Options{}) != before {
		t.Error("a delegation arriving changed the file, so conntrackd would restart")
	}
	// The control for that: a configured address changing does change the file.
	changed := rows.With(hatest.Row{Path: "/ipv6/address", Fields: hatest.M{"interface": "lan0", "address": "2001:db8:77::9/64"}}).Effective(t)
	if Render(changed, Options{}) == before || !has(changed, "2001:db8:77::9/128") {
		t.Error("control: a configured address is not in the file")
	}
}
