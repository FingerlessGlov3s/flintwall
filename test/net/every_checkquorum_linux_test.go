//go:build linux

package nettest

import (
	"fmt"
	"testing"
	"time"
)

// TestEveryCheckQuorum reads /routing/check down-when and up-when from the check's state, on three real
// targets that a peer answers for and stops answering for (its address is taken off, so the box's probes
// get no reply). The expected states are written from the rule itself: a check goes down once down-when
// of its targets are failing and comes back once up-when are passing, and otherwise stays as it was.
// Every step has a control on the other side of the line: one failing target short of down-when keeps it
// up, and one passing target short of up-when keeps it down. Both families.
func TestEveryCheckQuorum(t *testing.T) {
	b := newBox(t, "fw")
	peer := newNS(t, "peer")
	veth(t, b.NS, "cq1", peer, "cq2")
	b.Start()
	for _, f := range both {
		f := f
		t.Run(f.name, func(t *testing.T) {
			dev := "cq2"
			targets := []string{f.pick("192.0.2.2", "2001:db8:51::2"), f.pick("192.0.2.3", "2001:db8:51::3"), f.pick("192.0.2.4", "2001:db8:51::4")}
			plen := f.pick("/24", "/64")
			answer := func(i int, on bool) {
				verb := "del"
				if on {
					verb = "add"
				}
				args := []string{f.flag, "addr", verb, targets[i] + plen, "dev", dev}
				if on && f.v == 6 {
					args = append(args, "nodad")
				}
				peer.IP(args...)
			}
			// The peer's own address comes first, so the targets are secondaries: taking a primary address off
			// would take the others with it.
			peer.IP(f.flag, "addr", "add", f.pick("192.0.2.100/24", "2001:db8:51::100/64"), "dev", dev, "nodad")
			for i := range targets {
				answer(i, true)
			}
			x := b.Begin()
			x.Add(f.pick("/ip/address", "/ipv6/address"), addrRow(f, f.pick("192.0.2.1/24", "2001:db8:51::1/64"), "cq1"))
			id := x.Add("/routing/check", obj{"name": "quorum-" + f.name, "target": targets, "interval": "1s", "timeout": "300ms",
				"source-interface": "cq1", "fail-threshold": 1, "recover-threshold": 1, "down-when": 2, "up-when": "auto"})
			x.Commit()
			state := func() string { return fmt.Sprint(b.Status("/routing/check", id)["state"]) }
			is := func(what, want string) {
				t.Helper()
				eventually(t, 30*time.Second, what+": "+want, func() bool { return state() == want })
			}
			// stays says the state holds through several probe rounds: a short wait can't tell "not yet" from "never".
			stays := func(what, want string) {
				t.Helper()
				time.Sleep(5 * time.Second)
				if got := state(); got != want {
					t.Errorf("%s: the check is %s, wanted it to stay %s\n%v", what, got, want, b.Status("/routing/check", id))
				}
			}
			set := func(down, up any) {
				y := b.Begin()
				y.Set("/routing/check", id, obj{"down-when": down, "up-when": up})
				y.Commit()
			}
			is("all three answer", "up")

			// down-when=2, up-when=auto (3 - 2 + 1 = 2 passing to come back).
			answer(0, false)
			stays("down-when=2, one of three failing (the control)", "up")
			answer(1, false)
			is("down-when=2, two of three failing", "down")
			answer(2, false)
			is("down-when=2, all three failing", "down")
			answer(0, true)
			stays("up-when=auto, one of three passing (the control, one short of 2)", "down")
			answer(1, true)
			is("up-when=auto, two of three passing", "up")
			answer(2, true)

			// down-when=1: the one failing target the control above left alone is enough.
			set(1, "auto")
			answer(2, false)
			is("down-when=1, one of three failing", "down")
			answer(2, true)
			is("up-when=auto with down-when=1 (3 passing needed), all back", "up")

			// down-when=all: two of three failing is the control, three takes it down.
			set("all", 1)
			answer(0, false)
			answer(1, false)
			stays("down-when=all, two of three failing (the control)", "up")
			answer(2, false)
			is("down-when=all, three of three failing", "down")
			// up-when=1: one passing target brings it back, which up-when=auto with down-when=all would too.
			answer(0, true)
			is("up-when=1, one of three passing", "up")
			answer(0, false)
			is("down again with all three failing", "down")

			// up-when=2 with down-when=all: auto would be 1, so one passing target is the control.
			set("all", 2)
			is("down-when=all, all three still failing", "down")
			answer(0, true)
			stays("up-when=2, one of three passing (the control, auto would be up here)", "down")
			answer(1, true)
			is("up-when=2, two of three passing", "up")
			answer(1, false)
			stays("down-when=all, two of three failing keeps it up (the control)", "up")
			answer(0, false)
			is("down-when=all, all three failing, before up-when=all", "down")

			// up-when=all: two of three passing is the control, three brings it up.
			set("all", "all")
			answer(0, true)
			answer(1, true)
			stays("up-when=all, two of three passing (the control)", "down")
			answer(2, true)
			is("up-when=all, three of three passing", "up")
		})
	}
}

func init() {
	why := "TestEveryCheckQuorum: on three targets, down-when 2, 1 and all each take the check down at the rule's count and not one failing target short of it, and up-when auto, 1 and all each bring it back at the rule's count and not one passing target short of it, on IPv4 and IPv6"
	coveredBy(map[string]string{"/routing/check down-when": why, "/routing/check up-when": why})
}
