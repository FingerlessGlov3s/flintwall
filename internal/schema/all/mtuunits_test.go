package all

import (
	"regexp"
	"sort"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// A size that is a packet's or a frame's is a whole number: 1500 or 9000, never 1.46 KiB (A-4880). Every status
// field named for an MTU, an MSS or an MRU, or whose help says it is one, is a gauge in bytes-whole; a counter of
// bytes still scales. A config field of the kind counts in bytes, which a form shows as typed.
var packetSizeName = regexp.MustCompile(`(^|-)(l2mtu|mtu|mss|mru|advmss)(-|$)|(^|-)(path-mtu|mtu-tried)$|^(min|max)-(network|adjusted|frame)-size$|^edns-udp-size$`)
var packetSizeHelp = regexp.MustCompile(`\b(MTU|MSS|MRU)\b`)

func packetSizeProblems(objs []*schema.Object) (out []string, looked int) {
	for _, o := range objs {
		for _, f := range o.Status {
			m := f.Type.Meta()
			if m.Kind != "gauge" && m.Kind != "counter" {
				continue
			}
			named := packetSizeName.MatchString(f.Name) || (m.Unit == "bytes" && packetSizeHelp.MatchString(f.Help))
			if !named && m.Unit != "bytes-whole" {
				continue
			}
			looked++
			if m.Kind != "gauge" || m.Unit != "bytes-whole" {
				out = append(out, o.Path+" "+f.Name+": a packet size, shown scaled ("+m.Kind+" in "+m.Unit+")")
			}
		}
		for _, f := range o.Fields {
			if !packetSizeName.MatchString(f.Name) {
				continue
			}
			it, ok := f.Type.(schema.IntType)
			if !ok {
				if or, isOr := f.Type.(schema.OrType); isOr {
					it, ok = or.Elem.(schema.IntType)
				}
			}
			if ok && it.Unit != "bytes" {
				out = append(out, o.Path+" "+f.Name+": a packet size that does not count in bytes")
			}
			if _, isSize := f.Type.(schema.SizeType); isSize {
				out = append(out, o.Path+" "+f.Name+": a packet size typed as a size (1.46K), not a number")
			}
		}
	}
	sort.Strings(out)
	return out, looked
}

func TestPacketSizesAreNeverScaled(t *testing.T) {
	objs := Objects()
	problems, looked := packetSizeProblems(objs)
	for _, p := range problems {
		t.Error(p)
	}
	if looked < 20 {
		t.Errorf("only %d packet-size status fields were found: the check is not looking where they are", looked)
	}
	if !schema.StatusUnitKnown("bytes-whole") {
		t.Error("bytes-whole is not a status unit")
	}
}

// The control: a gauge of an MTU in plain bytes is found, and a counter of bytes is not asked to be whole.
func TestThePacketSizeCheckCanFail(t *testing.T) {
	st := func(n string, ty schema.Type, help string) schema.StatusField { return schema.StatusField{Name: n, Type: ty, Help: help} }
	bad := []*schema.Object{{Path: "/x", Status: []schema.StatusField{
		st("mtu", schema.Gauge("bytes"), "the MTU"),
		st("peer-limit", schema.Gauge("bytes"), "The MSS the peer sent."),
		st("rx-byte", schema.Counter("bytes"), "Bytes received."),
		st("memory-used", schema.Gauge("bytes"), "Memory in use."),
	}}}
	got, _ := packetSizeProblems(bad)
	joined := strings.Join(got, "\n")
	if !strings.Contains(joined, "/x mtu") || !strings.Contains(joined, "/x peer-limit") || strings.Contains(joined, "rx-byte") || strings.Contains(joined, "memory-used") {
		t.Errorf("the check reports the wrong fields:\n%s", joined)
	}
	good := []*schema.Object{{Path: "/x", Status: []schema.StatusField{st("mtu", schema.Gauge("bytes-whole"), "the MTU")}}}
	if p, n := packetSizeProblems(good); len(p) != 0 || n != 1 {
		t.Errorf("a whole-byte MTU is refused: %v %d", p, n)
	}
}
