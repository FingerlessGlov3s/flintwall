//go:build linux

package nettest

import (
	"strconv"
	"strings"
	"testing"
)

// rssRings is how many rings a port's indirection table spreads over, read with ethtool -x.
func rssRings(b *Box, name string) (int, bool) {
	out, err := b.NS.Try("ethtool", "-x", name)
	if err != nil || !strings.Contains(out, "indirection table") {
		return 0, false
	}
	rings := map[string]bool{}
	for _, l := range strings.Split(strings.SplitN(out, "RSS hash key", 2)[0], "\n") {
		if _, rest, ok := strings.Cut(strings.TrimSpace(l), ":"); ok && !strings.Contains(l, "table for") {
			for _, e := range strings.Fields(rest) {
				rings[e] = true
			}
		}
	}
	return len(rings), true
}

// combined is a port's combined channel count, read with ethtool -l, from its current settings.
func combined(b *Box, name string) int {
	v, err := ethLine(b, name, []string{"-l"}, "Current hardware settings", "Combined")
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(v)
	return n
}

// TestEthernetRSSDefault (A-2722, A-2723): a table written through the product is the user's to the
// kernel, which then refuses fewer channels than the table uses, and the product's refusal carries
// the kernel's reason, the same ethtool gets. rss-table=default gives the table back to the driver:
// status says whose it is, the same lower channel count is then taken (the positive control), and
// Verify finds no drift in a table the driver spread again. It needs a port with an indirection
// table and at least two channels: igb in the lab's physical box; the VM lab's virtio ports have one
// queue, and the others no table.
func TestEthernetRSSDefault(t *testing.T) {
	var nic string
	for _, n := range labNICs {
		if _, err := try("ip", "link", "show", "dev", n.root); err != nil {
			continue
		}
		out, err := try("ethtool", "-x", n.root)
		ch, _ := try("ethtool", "-l", n.root)
		if err == nil && strings.Contains(out, "indirection table") && !strings.Contains(out, "with 1 RX ring") && strings.Contains(ch, "Combined") {
			nic = n.root
			break
		}
	}
	if nic == "" {
		t.Skip("no port here has an indirection table over two or more rings")
	}
	b := newBox(t, "fw")
	b.moveNIC(nic, "tpr")
	b.NS.IP("link", "set", "tpr", "up")
	b.Start()
	b.NS.Try("ethtool", "-X", "tpr", "default")
	orig := combined(b, "tpr")
	if orig < 2 {
		t.Skipf("%s has %d channel(s) in use, and this needs two to lower", nic, orig)
	}
	if n, _ := rssRings(b, "tpr"); n != orig {
		t.Fatalf("the driver's own table spreads over %d rings, not the %d channels: this test reads tables wrongly", n, orig)
	}
	x := b.Begin()
	sel := x.Add("/interface/ethernet", obj{"default-name": "tpr"})
	x.Commit()
	defer func() {
		b.NS.Try("ethtool", "-X", "tpr", "default")
		b.NS.Try("ethtool", "-L", "tpr", "combined", strconv.Itoa(orig))
	}()
	if st := b.Status("/interface/ethernet", sel); show(st["rss-table-source"]) != "driver" {
		t.Errorf("before any table is written, status says it is %q's", show(st["rss-table-source"]))
	}

	// A table over every ring, written through the product. Not equal N: ethtool's default, as the
	// kernel fills it, is entry i on ring i mod N, which is equal N, so that is already there and isn't
	// written (the first box run asked for it and wrote nothing, rightly). Weights 2 1 1 ... differ.
	weights := "2" + strings.Repeat(" 1", orig-1)
	y := b.Begin()
	y.Set("/interface/ethernet", sel, obj{"rss-table": weights})
	if r := y.Commit(); !r.Touches("links") {
		t.Fatalf("rss-table %s planned nothing, so this can't show a written table:\n%s", weights, r)
	}
	if n, _ := rssRings(b, "tpr"); n != orig {
		t.Fatalf("the table written spreads over %d rings, not %d", n, orig)
	}
	if st := b.Status("/interface/ethernet", sel); show(st["rss-table-source"]) != "written" {
		t.Errorf("with a table written, status says it is %q's", show(st["rss-table-source"]))
	}

	// Fewer channels: the kernel refuses, and says why. ethtool, asked the same by hand, is the oracle
	// for the reason; it can't change anything, as the kernel refuses it.
	probe, perr := b.NS.Try("ethtool", "-L", "tpr", "combined", strconv.Itoa(orig-1))
	reason := netlinkReason(probe)
	if perr == nil || reason == "" {
		t.Fatalf("ethtool lowered the channels under a written table, or gave no reason (%v): %s", perr, probe)
	}
	if c := combined(b, "tpr"); c != orig {
		t.Fatalf("ethtool's refused write left %d channels, not %d", c, orig)
	}
	z := b.Begin()
	z.Set("/interface/ethernet", sel, obj{"channels": orig - 1})
	r := z.commitAcked()
	if r.Status == "applied" {
		t.Errorf("channels %d under a table over %d rings applied:\n%s", orig-1, orig, r)
	} else if !strings.Contains(r.raw, "channels") || !strings.Contains(r.raw, reason) {
		t.Errorf("the refusal doesn't name channels with the kernel's reason %q:\n%s", reason, r)
	}
	t.Logf("refused: %s (ethtool: %s)", refusalText(r), reason)
	if c := combined(b, "tpr"); c != orig {
		t.Errorf("a refused commit left %d channels, not %d", c, orig)
	}
	z.Discard()

	// default gives the table back. The driver's table then follows the channels, and is no drift.
	d := b.Begin()
	d.Set("/interface/ethernet", sel, obj{"rss-table": "default"})
	d.Commit()
	if st := b.Status("/interface/ethernet", sel); show(st["rss-table-source"]) != "driver" {
		t.Errorf("given back, status says the table is %q's", show(st["rss-table-source"]))
	}
	w := b.Begin()
	w.Set("/interface/ethernet", sel, obj{"channels": orig - 1})
	r = w.commitAcked()
	if r.Status != "applied" {
		t.Fatalf("the control: with the driver's table, channels %d should apply:\n%s", orig-1, r)
	}
	if c := combined(b, "tpr"); c != orig-1 {
		t.Errorf("channels %d applied, and the port has %d", orig-1, c)
	}
	if n, _ := rssRings(b, "tpr"); n != orig-1 {
		t.Errorf("the driver's table spreads over %d rings with %d channels", n, orig-1)
	}
	for _, dr := range r.Drift {
		if dr.Field == "rss-table" {
			t.Errorf("rss-table=default reads as drift once the driver spread its table again: %+v", dr)
		}
	}
	// And a later commit, with Verify after it, still doesn't rewrite it.
	v := b.Begin()
	v.Set("/interface/ethernet", sel, obj{"comment": "after default"})
	r = v.Commit()
	if strings.Contains(r.raw, "rss-table") {
		t.Errorf("a commit that doesn't touch rss-table planned or found it:\n%s", r)
	}

	// Back as it was, through the product.
	u := b.Begin()
	u.Set("/interface/ethernet", sel, obj{"channels": orig})
	u.Commit()
	u = b.Begin()
	u.Set("/interface/ethernet", sel, obj{"channels": nil, "rss-table": nil})
	u.Commit()
	if c := combined(b, "tpr"); c != orig {
		t.Errorf("set back, the port has %d channels, not %d", c, orig)
	}
}

// The reason is read from ethtool's two netlink lines wherever they start, without ethtool's offset;
// a lone line is the errno.
func TestNetlinkReason(t *testing.T) {
	out := "exit status 1: netlink error: requested channel count exceeds maximum (offset 32)\nnetlink error: Invalid argument"
	if got := netlinkReason(out); got != "requested channel count exceeds maximum" {
		t.Errorf("%q", got)
	}
	// The control: the errno alone is no reason.
	if got := netlinkReason("exit status 1: netlink error: Not supported"); got != "" {
		t.Errorf("%q", got)
	}
}
