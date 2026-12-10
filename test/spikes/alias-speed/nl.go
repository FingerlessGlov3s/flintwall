package main

import (
	"flag"
	"fmt"
	"math/rand"
	"net/netip"
	"slices"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// A nested attribute length is 16 bits, so one NEWSETELEM message holds at most 64 KiB of elements.
// The library does not split them, so this code does. Every chunk is in the same batch, which is
// what keeps the transaction whole.
const defaultChunk = 1500

// forceBuffers sizes the socket for the whole batch, which the kernel takes as one message.
func forceBuffers(snd, rcv int) nftables.SockOption {
	return func(c *netlink.Conn) error {
		rc, err := c.SyscallConn()
		if err != nil {
			return err
		}
		var serr error
		if err := rc.Control(func(fd uintptr) {
			if snd > 0 {
				serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUFFORCE, snd)
			}
			if serr == nil && rcv > 0 {
				serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, rcv)
			}
		}); err != nil {
			return err
		}
		return serr
	}
}

func familyOf(s string) nftables.TableFamily {
	switch s {
	case "ip":
		return nftables.TableFamilyIPv4
	case "ip6":
		return nftables.TableFamilyIPv6
	}
	return nftables.TableFamilyINet
}

func newConn(elems int) (*nftables.Conn, error) {
	return nftables.New(nftables.WithSockOptions(forceBuffers(elems*40+1<<20, 1<<24)))
}

func addChunks(c *nftables.Conn, set *nftables.Set, es []elem, chunk int, del bool) (int, error) {
	msgs := 0
	for len(es) > 0 {
		n := min(chunk, len(es))
		var err error
		if del {
			err = c.SetDeleteElements(set, toSetElements(es[:n]))
		} else {
			err = c.SetAddElements(set, toSetElements(es[:n]))
		}
		if err != nil {
			return msgs, err
		}
		es = es[n:]
		msgs++
	}
	return msgs, nil
}

func orderElems(es []elem, order string) {
	switch order {
	case "asc":
	case "desc":
		slices.Reverse(es)
	case "rand":
		rand.New(rand.NewSource(3)).Shuffle(len(es), func(i, j int) { es[i], es[j] = es[j], es[i] })
	}
}

func getSet(fam nftables.TableFamily, table, name string) (*nftables.Conn, *nftables.Table, *nftables.Set, error) {
	c, err := newConn(0)
	if err != nil {
		return nil, nil, nil, err
	}
	t := &nftables.Table{Name: table, Family: fam}
	s, err := c.GetSetByName(t, name)
	return c, t, s, err
}

func dumpSet(s *nftables.Set, c *nftables.Conn, family int) ([]iv, int, error) {
	raw, err := c.GetSetElements(s)
	if err != nil {
		return nil, 0, err
	}
	es := make([]elem, 0, len(raw))
	for _, r := range raw {
		a, ok := netip.AddrFromSlice(r.Key)
		if !ok {
			return nil, 0, fmt.Errorf("bad key %x", r.Key)
		}
		es = append(es, elem{a, r.IntervalEnd})
	}
	ivs, err := elemsToIVs(es, family)
	return ivs, len(raw), err
}

func cmdNL(args []string) error {
	fs := flag.NewFlagSet("nl", flag.ExitOnError)
	op := fs.String("op", "replace", "load, replace, diff, difflive, genswap, newset, swap, verify")
	famS := fs.String("fam", "inet", "table family")
	table := fs.String("table", "t", "table")
	setN := fs.String("set", "big", "set")
	newSet := fs.String("newset", "", "name of the new set, for genswap, newset, swap")
	oldF := fs.String("old", "", "old list, for diff")
	newF := fs.String("new", "", "new list")
	chunk := fs.Int("chunk", defaultChunk, "elements per message")
	order := fs.String("order", "asc", "element order: asc, desc, rand")
	addFirst := fs.Bool("addfirst", false, "diff: send adds before deletes")
	elemDiff := fs.Bool("elemdiff", false, "diff: smallest element-level difference, not whole ranges")
	noForce := fs.Bool("noforce", false, "use default socket buffers, to see what the library does alone")
	family := fs.Int("family", 4, "4 or 6")
	fs.Parse(args)

	t0 := time.Now()
	fam := familyOf(*famS)
	var newI, oldI []iv
	var err error
	if *newF != "" {
		if newI, err = loadCanon(*newF); err != nil {
			return err
		}
	}
	if *oldF != "" {
		if oldI, err = loadCanon(*oldF); err != nil {
			return err
		}
	}
	tParse := time.Since(t0)

	c0, t, set, err := getSet(fam, *table, *setN)
	if err != nil {
		return fmt.Errorf("get set: %w", err)
	}
	if *op == "verify" {
		got, nraw, err := dumpSet(set, c0, *family)
		if err != nil {
			return err
		}
		if !slices.Equal(got, newI) {
			first := "lengths differ"
			for i := 0; i < min(len(got), len(newI)); i++ {
				if got[i] != newI[i] {
					first = fmt.Sprintf("first difference at %d: got %s want %s", i, ivText(got[i]), ivText(newI[i]))
					break
				}
			}
			return fmt.Errorf("MISMATCH: kernel has %d ranges (%d elements), expected %d. %s", len(got), nraw, len(newI), first)
		}
		fmt.Printf("verify=ok ranges=%d elements=%d\n", len(got), nraw)
		return nil
	}

	nelem := len(newI)*2 + len(oldI)*2
	var c *nftables.Conn
	if *noForce {
		c, err = nftables.New()
	} else {
		c, err = newConn(nelem)
	}
	if err != nil {
		return err
	}

	t1 := time.Now()
	msgs, elems := 0, 0
	push := func(es []elem, del bool) error {
		n, err := addChunks(c, set, es, *chunk, del)
		msgs += n
		elems += len(es)
		return err
	}
	var tDump time.Duration
	switch *op {
	case "load":
		es := ivsToElems(newI)
		orderElems(es, *order)
		err = push(es, false)
	case "replace":
		c.FlushSet(set)
		es := ivsToElems(newI)
		orderElems(es, *order)
		err = push(es, false)
	case "diff", "difflive":
		if *op == "difflive" {
			td := time.Now()
			oldI, _, err = dumpSet(set, c0, *family)
			if err != nil {
				return fmt.Errorf("dump: %w", err)
			}
			tDump = time.Since(td)
			t1 = time.Now()
		}
		del, add := diffRangeElems(oldI, newI)
		if *elemDiff {
			del, add = diffElems(oldI, newI)
		}
		if *addFirst {
			if err = push(add, false); err == nil {
				err = push(del, true)
			}
		} else {
			if err = push(del, true); err == nil {
				err = push(add, false)
			}
		}
	case "newset", "genswap", "swap", "twophase":
		ns := &nftables.Set{Table: t, Name: *newSet, KeyType: set.KeyType, Interval: true}
		if *op == "swap" {
			if ns, err = c0.GetSetByName(t, *newSet); err != nil {
				return err
			}
		} else {
			if err = c.AddSet(ns, nil); err != nil {
				return err
			}
			msgs++
			es := ivsToElems(newI)
			orderElems(es, *order)
			var n int
			n, err = addChunks(c, ns, es, *chunk, false)
			msgs += n
			elems += len(es)
			if err != nil {
				return err
			}
		}
		if *op == "twophase" {
			// The new set is committed first, and only then is the rule pointed at it.
			if err = c.Flush(); err != nil {
				return fmt.Errorf("flush of new set: %w", err)
			}
			if c, err = newConn(0); err != nil {
				return err
			}
		}
		if *op != "newset" {
			var changed int
			if changed, err = repoint(c0, c, t, set.Name, ns); err != nil {
				return err
			}
			msgs += changed
			c.DelSet(set)
			msgs++
		}
	default:
		return fmt.Errorf("op %s", *op)
	}
	if err != nil {
		return err
	}
	tBuild := time.Since(t1)
	t2 := time.Now()
	if err := c.Flush(); err != nil {
		return fmt.Errorf("flush: %w", err)
	}
	tFlush := time.Since(t2)
	fmt.Printf("op=%s ranges=%d elements=%d msgs=%d parse_ms=%d dump_ms=%d build_ms=%d flush_ms=%d total_ms=%d %s\n",
		*op, len(newI), elems, msgs, tParse.Milliseconds(), tDump.Milliseconds(), tBuild.Milliseconds(), tFlush.Milliseconds(), time.Since(t0).Milliseconds(), heapReport())
	return nil
}

// repoint replaces every rule in the table that looks up the old set with the same rule looking up
// the new one. The rules are read back from the kernel, so nothing here has to compile them.
func repoint(read, c *nftables.Conn, t *nftables.Table, oldName string, ns *nftables.Set) (int, error) {
	chains, err := read.ListChainsOfTableFamily(t.Family)
	if err != nil {
		return 0, err
	}
	changed := 0
	for _, ch := range chains {
		if ch.Table.Name != t.Name {
			continue
		}
		rules, err := read.GetRules(t, ch)
		if err != nil {
			return 0, err
		}
		for _, r := range rules {
			touched := false
			for i, e := range r.Exprs {
				if l, ok := e.(*expr.Lookup); ok && l.SetName == oldName {
					cp := *l
					cp.SetName = ns.Name
					cp.SetID = ns.ID
					r.Exprs[i] = &cp
					touched = true
				}
			}
			if touched {
				c.ReplaceRule(&nftables.Rule{Table: t, Chain: ch, Handle: r.Handle, Exprs: r.Exprs})
				changed++
			}
		}
	}
	if changed == 0 {
		return 0, fmt.Errorf("no rule looks up set %s", oldName)
	}
	return changed, nil
}

// cmdFuzz checks interval semantics of the element-level difference. It applies many random
// generations, including ranges that touch across generations, and compares what the kernel holds.
func cmdFuzz(args []string) error {
	fs := flag.NewFlagSet("fuzz", flag.ExitOnError)
	famS := fs.String("fam", "inet", "family")
	setN := fs.String("set", "big", "set")
	family := fs.Int("family", 4, "4 or 6")
	rounds := fs.Int("rounds", 200, "rounds")
	seed := fs.Int64("seed", 42, "seed")
	raw := fs.Bool("raw", false, "use the raw writer")
	show := fs.Int("show", 3, "print the details of this many failures")
	showMax := fs.Int("showmax", 1000, "only print failures of at most this many elements")
	order := fs.String("addorder", "asc", "order of added elements: asc or desc")
	shown := 0
	elemDiff := fs.Bool("elemdiff", false, "element-level difference, not whole ranges")
	noEdges := fs.Bool("noedges", false, "never use the bottom or the top of the address space")
	fs.Parse(args)
	rng := rand.New(rand.NewSource(*seed))
	fam := familyOf(*famS)
	base := "240.0.0.0"
	if *family == 6 {
		base = "2001:db8::"
	}
	baseA := netip.MustParseAddr(base)
	// A small universe, so ranges collide, touch, split and merge all the time.
	randGen := func() []iv {
		var l []iv
		for i, n := 0, 1+rng.Intn(60); i < n; i++ {
			lo := addN(baseA, uint64(rng.Intn(600)))
			l = append(l, iv{lo, addN(lo, uint64(rng.Intn(12)))})
		}
		if rng.Intn(20) == 0 && !*noEdges {
			top := netip.MustParseAddr("255.255.255.255")
			if *family == 6 {
				top = netip.MustParseAddr("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")
			}
			l = append(l, iv{top.Prev(), top})
		}
		if rng.Intn(20) == 0 && *family == 4 && !*noEdges {
			z := netip.MustParseAddr("0.0.0.0")
			l = append(l, iv{z, addN(z, 3)})
		}
		return mergeIVs(l)
	}
	c0, t, set, err := getSet(fam, "t", *setN)
	if err != nil {
		return err
	}
	_ = t
	c, err := newConn(4096)
	if err != nil {
		return err
	}
	c.FlushSet(set)
	if err := c.Flush(); err != nil {
		return err
	}
	var cur []iv
	failures, applied := 0, 0
	for i := 0; i < *rounds; i++ {
		var next []iv
		if rng.Intn(2) == 0 {
			next = randGen()
		} else if len(cur) > 0 {
			next = mutate(slices.Clone(cur), 30, rng)
		} else {
			next = randGen()
		}
		del, add := diffRangeElems(cur, next)
		if *elemDiff {
			del, add = diffElems(cur, next)
		}
		if *order == "desc" {
			slices.Reverse(add)
		}
		var ferr error
		if *raw {
			ferr = rawApply(uint8(fam), "t", *setN, *family, nil, del, add, defaultChunk, false)
		} else {
			c, err = newConn(4096)
			if err != nil {
				return err
			}
			if _, err := addChunks(c, set, del, defaultChunk, true); err != nil {
				return err
			}
			if _, err := addChunks(c, set, add, defaultChunk, false); err != nil {
				return err
			}
			ferr = c.Flush()
		}
		if ferr != nil {
			failures++
			fmt.Printf("round %d: kernel refused: %v (del=%d add=%d)\n", i, ferr, len(del), len(add))
			if len(del)+len(add) <= *showMax && shown < *show {
				shown++
				fmt.Printf("  cur=%v\n  next=%v\n  del=%v\n  add=%v\n", fmtIVs(cur), fmtIVs(next), fmtElems(del), fmtElems(add))
			}
			// Recover with a whole replace.
			c, _ = newConn(4096)
			c.FlushSet(set)
			addChunks(c, set, ivsToElems(next), defaultChunk, false)
			if err := c.Flush(); err != nil {
				return fmt.Errorf("recovery failed: %w", err)
			}
		} else {
			applied++
		}
		got, _, err := dumpSet(set, c0, *family)
		if err != nil {
			return fmt.Errorf("round %d dump: %w", i, err)
		}
		if !slices.Equal(got, next) {
			fmt.Printf("round %d: MISMATCH got=%v want=%v\n", i, fmtIVs(got), fmtIVs(next))
			failures++
		}
		cur = next
	}
	fmt.Printf("fuzz family=%d rounds=%d applied=%d failures=%d\n", *family, *rounds, applied, failures)
	return nil
}

func fmtIVs(l []iv) []string {
	out := make([]string, len(l))
	for i, r := range l {
		out[i] = ivText(r)
	}
	return out
}

func fmtElems(l []elem) []string {
	out := make([]string, len(l))
	for i, e := range l {
		out[i] = e.key.String()
		if e.end {
			out[i] += "(end)"
		}
	}
	return out
}
