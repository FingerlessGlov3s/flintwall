package netdev

import (
	"errors"

	"encoding/binary"
	"flintwall.org/flintwall/internal/recon"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestRouteViewMeasure is the measurement behind the route view's narrow read: the time to
// read a table of N routes as the view did (every route parsed, every row made) against the narrow
// read for one destination. It needs root and changes the box's routes for the length of the run (a
// dummy interface and N routes through it, all removed), so it runs only with FW_MEASURE_ROUTES=N.
func TestRouteViewMeasure(t *testing.T) {
	n := 0
	fmt.Sscan(os.Getenv("FW_MEASURE_ROUTES"), &n)
	if n == 0 || os.Getuid() != 0 {
		t.Skip("a measurement: FW_MEASURE_ROUTES=<routes> as root")
	}
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v %s", args, err, out)
		}
	}
	run("link", "add", "fwm0", "type", "dummy")
	defer exec.Command("ip", "link", "del", "fwm0").Run()
	run("link", "set", "fwm0", "up")
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "route add %s dev fwm0\n", benchPrefix(i))
	}
	cmd := exec.Command("ip", "-6", "-batch", "-")
	cmd.Stdin = strings.NewReader(b.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ip -batch: %v %s", err, out)
	}
	run("-6", "route", "add", "default", "dev", "fwm0", "metric", "9999")
	defer exec.Command("ip", "-6", "route", "del", "default", "dev", "fwm0", "metric", "9999").Run()
	links, err := readLinks()
	if err != nil {
		t.Fatal(err)
	}
	names := map[uint32]string{tableMain: "main", tableLocal: "local", tableDefault: "default"}
	q, _ := parseRouteViewQuery(map[string]string{"dst-address": "::/0", "table": "main"}, names, 0)
	for i := 0; i < 3; i++ {
		t0 := time.Now()
		list, err := listRoutesWhere(links, nil)
		if err != nil {
			t.Fatal(err)
		}
		a := &RoutesActual{Routes: indexRoutes(list), Owned: map[string]bool{}}
		read := time.Since(t0)
		t1 := time.Now()
		rows, err := routeViewRows(a, names, map[uint32]bool{}, routeViewQuery{dst: netip.Prefix{}})
		full := time.Since(t1)
		over := ""
		if err != nil {
			over = " (refused as too big)"
		}
		t2 := time.Now()
		nlist, err := listRoutesWhere(links, q.keep())
		if err != nil {
			t.Fatal(err)
		}
		na := &RoutesActual{Routes: indexRoutes(nlist), Owned: map[string]bool{}}
		nrows, _ := routeViewRows(na, names, map[uint32]bool{}, q)
		narrow := time.Since(t2)
		t.Logf("%d routes (%d read): the whole read %s + the rows %s%s (%d rows); the narrow read %s (%d rows)",
			n, len(list), read.Round(time.Millisecond), full.Round(time.Millisecond), over, len(rows), narrow.Round(time.Millisecond), len(nrows))
	}
}

// TestRouteReadMeasure is the measurement: what a trigger's route or
// check condition costs each second on a big IPv6 table, as it was (a dump of both families, parsing
// the destination's messages), as it is now for an IPv4 destination (the IPv4 family only), for an
// IPv6 one with the read kept, and the status readers' kept read. Run as root with
// FW_MEASURE_ROUTES=N on a lab VM; it adds N IPv6 routes through a dummy interface and removes them.
func TestRouteReadMeasure(t *testing.T) {
	n := 0
	fmt.Sscan(os.Getenv("FW_MEASURE_ROUTES"), &n)
	if n == 0 || os.Getuid() != 0 {
		t.Skip("a measurement: FW_MEASURE_ROUTES=<routes> as root")
	}
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v %s", args, err, out)
		}
	}
	run("link", "add", "fwm1", "type", "dummy")
	defer exec.Command("ip", "link", "del", "fwm1").Run()
	run("link", "set", "fwm1", "up")
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "route add %s dev fwm1\n", benchPrefix(i))
	}
	cmd := exec.Command("ip", "-6", "-batch", "-")
	cmd.Stdin = strings.NewReader(b.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ip -batch: %v %s", err, out)
	}
	links, err := readLinks()
	if err != nil {
		t.Fatal(err)
	}
	names := map[uint32]string{tableMain: "main", tableLocal: "local", tableDefault: "default"}
	q6, _ := parseRouteViewQuery(map[string]string{"dst-address": "::/0", "table": "main"}, names, 0)
	q4, _ := parseRouteViewQuery(map[string]string{"dst-address": "0.0.0.0/0", "table": "main"}, names, 0)
	k := &Kernel{}
	k.routeEv.watching.Store(true)
	timeit := func(f func()) time.Duration {
		t0 := time.Now()
		f()
		return time.Since(t0)
	}
	for i := 0; i < 3; i++ {
		both := timeit(func() { listRoutesWhere(links, q6.keep()) })
		fam4 := timeit(func() { listRoutesFams(links, q4.keep(), viewFamilies(q4), nil) })
		first := timeit(func() { k.viewRoutes(links, q6) })
		kept := timeit(func() { k.viewRoutes(links, q6) })
		t.Logf("%d IPv6 routes: both families %s; the IPv4 destination's family only %s; the IPv6 destination read %s, then kept %s (kernel reads %d)",
			n, both.Round(time.Millisecond), fam4.Round(time.Millisecond), first.Round(time.Millisecond), kept.Round(time.Microsecond), k.routeReads.dumps.Load())
		k.routeEv.anySeq.Add(1)
	}
}

// TestRouteReadTableMeasure is the measurement for ROUTE-READ-KERNEL-FILTER-1: what a read for one
// table costs when the kernel is asked for that table alone (a strict dump with a table attribute),
// against the plain dump of every table, with N IPv6 routes in the wanted table (the table filter
// cannot help: the one table is the big one) and with N in another table (it can), each with the
// table quiet and while routes in the big table are replaced as fast as ip can. It checks that the two
// reads return the same routes, for both families, and a table no IPv4 route is in. Run as root with
// FW_MEASURE_ROUTES=N on a lab VM.
func TestRouteReadTableMeasure(t *testing.T) {
	n := 0
	fmt.Sscan(os.Getenv("FW_MEASURE_ROUTES"), &n)
	if n == 0 || os.Getuid() != 0 {
		t.Skip("a measurement: FW_MEASURE_ROUTES=<routes> as root")
	}
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v %s", args, err, out)
		}
	}
	run("link", "add", "fwm2", "type", "dummy")
	defer exec.Command("ip", "link", "del", "fwm2").Run()
	run("link", "set", "fwm2", "up")
	run("addr", "add", "192.0.2.1/24", "dev", "fwm2")
	run("-6", "addr", "add", "2001:db8:99::1/64", "dev", "fwm2", "nodad")
	batch := func(table string, verb string, count int) {
		t.Helper()
		var b strings.Builder
		for i := 0; i < count; i++ {
			fmt.Fprintf(&b, "route %s %s dev fwm2%s\n", verb, benchPrefix(i), table)
		}
		cmd := exec.Command("ip", "-6", "-batch", "-")
		cmd.Stdin = strings.NewReader(b.String())
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("ip -batch: %v %s", err, out)
		}
	}
	// A few routes of both families in main and in the other table: what the checks compare.
	run("route", "add", "198.51.100.0/24", "dev", "fwm2")
	run("-6", "route", "add", "2001:db8:98::/48", "dev", "fwm2")
	run("route", "add", "203.0.113.0/24", "dev", "fwm2", "table", "4242")
	run("-6", "route", "add", "2001:db8:97::/48", "dev", "fwm2", "table", "4242")
	defer exec.Command("ip", "route", "flush", "table", "4242").Run()
	defer exec.Command("ip", "-6", "route", "flush", "table", "4242").Run()
	links, err := readLinks()
	if err != nil {
		t.Fatal(err)
	}
	names := map[uint32]string{tableMain: "main", tableLocal: "local", tableDefault: "default", 4242: "t4242"}
	same := func(dst, table string) {
		t.Helper()
		q, _ := parseRouteViewQuery(map[string]string{"dst-address": dst, "table": table}, names, 0)
		a, err1 := listRoutesFams(links, q.keep(), viewFamilies(q), nil)
		b, err2 := listRoutesFamsTable(links, q.keep(), viewFamilies(q), q.table, nil)
		if err1 != nil || err2 != nil {
			t.Fatalf("%s in %s: %v %v", dst, table, err1, err2)
		}
		if fmt.Sprint(a) != fmt.Sprint(b) {
			t.Errorf("%s in %s: the plain read gave %v, the table read %v", dst, table, a, b)
		}
		t.Logf("%s in %s: %d routes by both reads", dst, table, len(a))
	}
	timeit := func(f func()) time.Duration {
		t0 := time.Now()
		f()
		return time.Since(t0)
	}
	round := func(label, bigTable string) {
		q6, _ := parseRouteViewQuery(map[string]string{"dst-address": "::/0", "table": "main"}, names, 0)
		if os.Getenv("FW_MEASURE_QUIET") != "" && strings.Contains(label, "churning") {
			return
		}
		for i := 0; i < 3; i++ {
			plain := timeit(func() { listRoutesFams(links, q6.keep(), viewFamilies(q6), nil) })
			tab := timeit(func() { listRoutesFamsTable(links, q6.keep(), viewFamilies(q6), q6.table, nil) })
			t.Logf("%s, %d IPv6 routes in %s: plain %s, table read %s", label, n, bigTable, plain.Round(time.Millisecond), tab.Round(time.Millisecond))
		}
	}
	// FW_MEASURE_QUIET leaves out the rounds with the table changing, which take minutes a read at a million routes.
	quietOnly := os.Getenv("FW_MEASURE_QUIET") != ""
	churn := func(table string) (stop func()) {
		if quietOnly {
			return func() {}
		}
		done := make(chan struct{})
		finished := make(chan struct{})
		go func() {
			defer close(finished)
			for {
				select {
				case <-done:
					return
				default:
				}
				batch(table, "replace", 5000)
			}
		}()
		return func() { close(done); <-finished }
	}
	// The big table is main.
	batch("", "add", n)
	same("2001:db8:98::/48", "main")
	same("198.51.100.0/24", "main")
	same("2001:db8:97::/48", "t4242")
	same("203.0.113.0/24", "t4242")
	same("0.0.0.0/0", "main")
	round("big table is the wanted one, quiet", "main")
	stop := churn("")
	round("big table is the wanted one, churning", "main")
	stop()
	batch("", "del", n)
	// The big table is another one.
	batch(" table 4242", "add", n)
	same("2001:db8:98::/48", "main")
	same("2001:db8:97::/48", "t4242")
	round("big table is another, quiet", "4242")
	stop = churn(" table 4242")
	round("big table is another, churning", "4242")
	stop()
	batch(" table 4242", "del", n)
}

// TestRouteReadTableMissing is the table read's fallback: a table the kernel has none of (for IPv4
// the strict dump answers "no such table") reads as the plain dump does, an empty list, with no
// error, in both families, and a table that exists reads the same by both. Root, and
// FW_MEASURE_ROUTES set to anything (it adds two routes, in table 4244).
func TestRouteReadTableMissing(t *testing.T) {
	if os.Getenv("FW_MEASURE_ROUTES") == "" || os.Getuid() != 0 {
		t.Skip("a lab check: root, and FW_MEASURE_ROUTES set")
	}
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v %s", args, err, out)
		}
	}
	run("link", "add", "fwm3", "type", "dummy")
	defer exec.Command("ip", "link", "del", "fwm3").Run()
	run("link", "set", "fwm3", "up")
	run("route", "add", "203.0.113.0/24", "dev", "fwm3", "table", "4244")
	run("-6", "route", "add", "2001:db8:96::/48", "dev", "fwm3", "table", "4244")
	links, err := readLinks()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		table uint32
		want  int
	}{{4244, 2}, {4245, 0}} {
		for _, fams := range [][]int{{4}, {6}, {4, 6}} {
			// The read's own keep function, as the view's is: it names the table, so a read the strict dump
			// refused and the plain one answered still gives that table's routes alone.
			keep := func(m []byte) bool { return len(m) > 12 && tableOf(m) == c.table }
			a, err1 := listRoutesFams(links, keep, fams, nil)
			b, err2 := listRoutesFamsTable(links, keep, fams, c.table, nil)
			if err1 != nil || err2 != nil {
				t.Fatalf("table %d families %v: %v %v", c.table, fams, err1, err2)
			}
			if fmt.Sprint(a) != fmt.Sprint(b) {
				t.Errorf("table %d families %v: plain %v, table read %v", c.table, fams, a, b)
			}
			if n := c.want / 2 * len(fams); len(b) != n {
				t.Errorf("table %d families %v: %d routes, want %d", c.table, fams, len(b), n)
			}

		}
	}
}

// tableOf is a route message's table, from the table attribute or the header.
func tableOf(m []byte) uint32 {
	table := uint32(m[4])
	rtAttrs(m[12:], func(typ uint16, v []byte) {
		if typ == unix.RTA_TABLE && len(v) >= 4 {
			table = binary.NativeEndian.Uint32(v)
		}
	})
	return table
}

// TestRouteReadTableDefaults compares the plain and the table read for two default routes of
// different metrics and protocols in main, in both families, as a WAN pair has them. Run it in a
// network namespace of its own (`ip netns exec`), as the host's own defaults would be read too.
func TestRouteReadTableDefaults(t *testing.T) {
	if os.Getenv("FW_MEASURE_ROUTES") == "" || os.Getuid() != 0 {
		t.Skip("a lab check: root, and FW_MEASURE_ROUTES set")
	}
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v %s", args, err, out)
		}
	}
	for i, d := range []string{"fwm4", "fwm5"} {
		run("link", "add", d, "type", "dummy")
		defer exec.Command("ip", "link", "del", d).Run()
		run("link", "set", d, "up")
		run("addr", "add", fmt.Sprintf("192.0.2.%d/24", 2+i*10), "dev", d)
		run("-6", "addr", "add", fmt.Sprintf("2001:db8:%d::2/64", 10+i), "dev", d, "nodad")
	}
	// Protocols other than the kernel's "boot" and a type other than unicast: the strict dump's header
	// filters must be off, or only the boot-protocol unicast routes come back (the first version of the
	// table read asked for exactly those, and the trigger route tests caught it).
	run("route", "add", "default", "via", "192.0.2.1", "dev", "fwm4", "proto", "static")
	run("route", "add", "default", "via", "192.0.2.11", "dev", "fwm5", "metric", "3", "proto", "dhcp")
	run("-6", "route", "add", "default", "via", "2001:db8:10::1", "dev", "fwm4", "proto", "static")
	run("-6", "route", "add", "default", "via", "2001:db8:11::1", "dev", "fwm5", "metric", "3", "proto", "dhcp")
	run("route", "add", "blackhole", "198.51.100.0/24", "proto", "77")
	run("-6", "route", "add", "blackhole", "2001:db8:95::/48", "proto", "77")
	links, err := readLinks()
	if err != nil {
		t.Fatal(err)
	}
	names := map[uint32]string{tableMain: "main", tableLocal: "local", tableDefault: "default"}
	for _, dst := range []string{"0.0.0.0/0", "::/0"} {
		q, _ := parseRouteViewQuery(map[string]string{"dst-address": dst, "table": "main"}, names, 0)
		a, err1 := listRoutesFams(links, q.keep(), viewFamilies(q), nil)
		b, err2 := listRoutesFamsTable(links, q.keep(), viewFamilies(q), q.table, nil)
		t.Logf("%s: plain %d routes (%v), table read %d routes (%v)", dst, len(a), err1, len(b), err2)
		if fmt.Sprint(a) != fmt.Sprint(b) || len(a) < 2 {
			t.Errorf("%s: plain %v, table %v", dst, a, b)
		}
	}
	for _, dst := range []string{"198.51.100.0/24", "2001:db8:95::/48"} {
		q, _ := parseRouteViewQuery(map[string]string{"dst-address": dst, "table": "main"}, names, 0)
		a, _ := listRoutesFams(links, q.keep(), viewFamilies(q), nil)
		b, _ := listRoutesFamsTable(links, q.keep(), viewFamilies(q), q.table, nil)
		if fmt.Sprint(a) != fmt.Sprint(b) || len(a) != 1 || a[0].Type != "blackhole" {
			t.Errorf("%s: plain %v, table %v", dst, a, b)
		}
	}
}

// TestRouteReadChurnMeasure is the measurement for ROUTE-READ-CHURN-1 (A-2838): what a read of a big
// table returns while the table is changed as fast as ip can, to the end of the kernel's retries: how
// long it took, whether it returned a list or an error, and the error's words. The plain dump and the
// table read are each read twice, then the view's own read (viewRoutes) once with the cache, to show
// what the route view would answer. Run as root with FW_MEASURE_ROUTES=N (a million is the case) on a
// lab VM; FW_MEASURE_CHURN_READS=N sets how many reads of each kind (2).
func TestRouteReadChurnMeasure(t *testing.T) {
	n := 0
	fmt.Sscan(os.Getenv("FW_MEASURE_ROUTES"), &n)
	if n == 0 || os.Getuid() != 0 {
		t.Skip("a measurement: FW_MEASURE_ROUTES=<routes> as root")
	}
	reads := 2
	fmt.Sscan(os.Getenv("FW_MEASURE_CHURN_READS"), &reads)
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v %s", args, err, out)
		}
	}
	run("link", "add", "fwm3", "type", "dummy")
	defer exec.Command("ip", "link", "del", "fwm3").Run()
	run("link", "set", "fwm3", "up")
	batch := func(verb string, count int) {
		t.Helper()
		var b strings.Builder
		for i := 0; i < count; i++ {
			fmt.Fprintf(&b, "route %s %s dev fwm3\n", verb, benchPrefix(i))
		}
		cmd := exec.Command("ip", "-6", "-batch", "-")
		cmd.Stdin = strings.NewReader(b.String())
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("ip -batch: %v %s", err, out)
		}
	}
	batch("add", n)
	defer batch("del", n)
	links, err := readLinks()
	if err != nil {
		t.Fatal(err)
	}
	names := map[uint32]string{tableMain: "main", tableLocal: "local", tableDefault: "default"}
	q6, _ := parseRouteViewQuery(map[string]string{"dst-address": "::/0", "table": "main"}, names, 0)
	// A quiet read first: the list the churning reads are compared with.
	t0 := time.Now()
	quiet, err := listRoutesFamsTable(links, q6.keep(), viewFamilies(q6), q6.table, nil)
	t.Logf("quiet table read: %d routes, %s, error %v", len(quiet), time.Since(t0).Round(time.Millisecond), err)
	done, finished := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(finished)
		for {
			select {
			case <-done:
				return
			default:
			}
			batch("replace", 5000)
		}
	}()
	defer func() { close(done); <-finished }()
	time.Sleep(2 * time.Second)
	report := func(label string, f func() ([]KernelRoute, error)) {
		t0 := time.Now()
		list, err := f()
		t.Logf("churning, %s: %s, %d routes returned, error: %v", label, time.Since(t0).Round(time.Millisecond), len(list), err)
	}
	for i := 0; i < reads; i++ {
		report("plain dump", func() ([]KernelRoute, error) { return listRoutesFams(links, q6.keep(), viewFamilies(q6), nil) })
		report("table read", func() ([]KernelRoute, error) {
			return listRoutesFamsTable(links, q6.keep(), viewFamilies(q6), q6.table, nil)
		})
	}
	k := &Kernel{}
	k.routeEv.watching.Store(true)
	report("the view's read (viewRoutes)", func() ([]KernelRoute, error) { return k.viewRoutes(links, q6) })
}

// TestRouteViewReadIsCutUnderChurn is the lab check of ROUTE-READ-CHURN-1's deadline (A-2838): with N
// routes changing as fast as ip can, the route view's read of the table ends at its limit (set to 5
// seconds here) with ErrViewChanging, not after the kernel's retries; a second read while the first
// still finishes is refused at once; and after the churn stops and the first has finished, the same
// read returns the one route asked for (the positive control: the cut is not a read that always
// fails). Run as root with FW_MEASURE_ROUTES=N on a lab VM, a million being the case.
func TestRouteViewReadIsCutUnderChurn(t *testing.T) {
	n := 0
	fmt.Sscan(os.Getenv("FW_MEASURE_ROUTES"), &n)
	if n == 0 || os.Getuid() != 0 {
		t.Skip("a measurement: FW_MEASURE_ROUTES=<routes> as root")
	}
	old := routeViewReadLimit
	routeViewReadLimit = 5 * time.Second
	defer func() { routeViewReadLimit = old }()
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v %s", args, err, out)
		}
	}
	run("link", "add", "fwm4", "type", "dummy")
	defer exec.Command("ip", "link", "del", "fwm4").Run()
	run("link", "set", "fwm4", "up")
	batch := func(verb string, count int) {
		t.Helper()
		var b strings.Builder
		for i := 0; i < count; i++ {
			fmt.Fprintf(&b, "route %s %s dev fwm4\n", verb, benchPrefix(i))
		}
		cmd := exec.Command("ip", "-6", "-batch", "-")
		cmd.Stdin = strings.NewReader(b.String())
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("ip -batch: %v %s", err, out)
		}
	}
	batch("add", n)
	defer batch("del", n)
	run("-6", "route", "add", "2001:db8:fff::/48", "dev", "fwm4")
	links, err := readLinks()
	if err != nil {
		t.Fatal(err)
	}
	names := map[uint32]string{tableMain: "main", tableLocal: "local", tableDefault: "default"}
	q, _ := parseRouteViewQuery(map[string]string{"dst-address": "2001:db8:fff::/48", "table": "main"}, names, 0)
	k := &Kernel{}
	if list, err := k.viewRoutes(links, q); err != nil || len(list) != 1 {
		t.Fatalf("control, the quiet read: %d routes, error %v", len(list), err)
	}
	k.routeEv.anySeq.Add(1)
	k.routeEv.watching.Store(false) // no kept read: every call goes to the kernel
	done, finished := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(finished)
		for {
			select {
			case <-done:
				return
			default:
			}
			batch("replace", 5000)
		}
	}()
	time.Sleep(2 * time.Second)
	t0 := time.Now()
	_, err = k.viewRoutes(links, q)
	took := time.Since(t0)
	t.Logf("the read under churn: %s, error: %v", took.Round(time.Millisecond), err)
	if !errors.Is(err, recon.ErrViewChanging) || took > 8*time.Second {
		t.Errorf("under churn the read gave %v after %s, want ErrViewChanging within about 5s", err, took)
	}
	t0 = time.Now()
	_, err2 := k.viewRoutes(links, q)
	if !errors.Is(err2, recon.ErrViewChanging) || time.Since(t0) > time.Second {
		t.Errorf("a second read while the first finishes: %v after %s, want ErrViewChanging at once", err2, time.Since(t0))
	}
	close(done)
	<-finished
	for i := 0; i < 600 && k.viewReading.Load(); i++ {
		time.Sleep(500 * time.Millisecond)
	}
	if k.viewReading.Load() {
		t.Fatal("the cut read never finished")
	}
	list, err := k.viewRoutes(links, q)
	if err != nil || len(list) != 1 {
		t.Errorf("control, after the churn stopped: %d routes, error %v", len(list), err)
	}
}
