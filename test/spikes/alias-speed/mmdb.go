package main

import (
	"flag"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

// Extracting prefixes from an MMDB file. Network iteration is in address order within each family,
// so merging is a single pass that holds only the result. That order is checked, not assumed.
type merger struct {
	four, six []iv
	raw4      int
	raw6      int
	unordered int
}

func (m *merger) add(p netip.Prefix) {
	r := prefixIV(p)
	l := &m.six
	if r.lo.Is4() {
		l = &m.four
		m.raw4++
	} else {
		m.raw6++
	}
	if n := len(*l); n > 0 {
		last := &(*l)[n-1]
		if r.lo.Compare(last.hi) <= 0 {
			m.unordered++
		}
		if nx := last.hi.Next(); nx.IsValid() && r.lo == nx {
			last.hi = r.hi
			return
		}
	}
	*l = append(*l, r)
}

// cmdMM has these modes:
//
//	country -cc GB,FR      one alias from a country database, or a city database
//	asn -asn 64496         one alias from an ASN database
//	every                  one pass, one merged list per country, plus the union of all countries
//	topasn                 one pass, the AS numbers with the most merged prefixes
func cmdMM(args []string) error {
	fs := flag.NewFlagSet("mm", flag.ExitOnError)
	mode := fs.String("mode", "country", "country, asn, every, topasn")
	db := fs.String("db", "", "mmdb file")
	cc := fs.String("cc", "", "country codes, comma separated")
	asn := fs.Uint("asn", 0, "AS number")
	out := fs.String("out", "", "output prefix: writes <out>.v4 and <out>.v6. Empty writes nothing")
	top := fs.Int("top", 5, "how many to report")
	fs.Parse(args)

	t0 := time.Now()
	r, err := maxminddb.Open(*db)
	if err != nil {
		return err
	}
	defer r.Close()

	report := func(label string, m *merger) {
		fmt.Printf("%s raw4=%d merged4=%d raw6=%d merged6=%d unordered=%d\n", label, m.raw4, len(m.four), m.raw6, len(m.six), m.unordered)
	}
	writeOut := func(prefix string, m *merger) error {
		if prefix == "" {
			return nil
		}
		if err := writeList(prefix+".v4", m.four); err != nil {
			return err
		}
		return writeList(prefix+".v6", m.six)
	}
	total := 0

	switch *mode {
	case "country":
		want := map[string]bool{}
		for _, c := range strings.Split(*cc, ",") {
			want[c] = true
		}
		m := &merger{}
		// A record usually stands for many networks, so remember the answer per record.
		memo := map[uintptr]bool{}
		for res := range r.Networks() {
			if err := res.Err(); err != nil {
				return err
			}
			total++
			hit, ok := memo[res.Offset()]
			if !ok {
				var code string
				if err := res.DecodePath(&code, "country", "iso_code"); err != nil {
					return err
				}
				hit = want[code]
				memo[res.Offset()] = hit
			}
			if hit {
				m.add(res.Prefix())
			}
		}
		report("cc="+*cc, m)
		if err := writeOut(*out, m); err != nil {
			return err
		}
	case "asn":
		m := &merger{}
		for res := range r.Networks() {
			if err := res.Err(); err != nil {
				return err
			}
			total++
			var n uint
			if err := res.DecodePath(&n, "autonomous_system_number"); err != nil {
				return err
			}
			if n == *asn {
				m.add(res.Prefix())
			}
		}
		report(fmt.Sprintf("asn=%d", *asn), m)
		if err := writeOut(*out, m); err != nil {
			return err
		}
	case "every":
		per := map[string]*merger{}
		all := &merger{}
		none := &merger{}
		for res := range r.Networks() {
			if err := res.Err(); err != nil {
				return err
			}
			total++
			var code string
			if err := res.DecodePath(&code, "country", "iso_code"); err != nil {
				return err
			}
			if code == "" {
				none.add(res.Prefix())
				continue
			}
			m := per[code]
			if m == nil {
				m = &merger{}
				per[code] = m
			}
			m.add(res.Prefix())
			all.add(res.Prefix())
		}
		report("union-of-all-countries", all)
		report("networks-with-record-but-no-country", none)
		sum4, sum6 := 0, 0
		codes := make([]string, 0, len(per))
		for c, m := range per {
			codes = append(codes, c)
			sum4 += len(m.four)
			sum6 += len(m.six)
		}
		fmt.Printf("countries=%d sum_of_per_country_merged4=%d sum_of_per_country_merged6=%d\n", len(codes), sum4, sum6)
		sort.Slice(codes, func(i, j int) bool {
			return len(per[codes[i]].four)+len(per[codes[i]].six) > len(per[codes[j]].four)+len(per[codes[j]].six)
		})
		for _, c := range codes[:min(*top, len(codes))] {
			report("top cc="+c, per[c])
		}
		if err := writeOut(*out, all); err != nil {
			return err
		}
	case "half":
		// About half the countries in one alias: real prefixes that merge far less than all of them.
		m := &merger{}
		for res := range r.Networks() {
			if err := res.Err(); err != nil {
				return err
			}
			total++
			var code string
			if err := res.DecodePath(&code, "country", "iso_code"); err != nil {
				return err
			}
			if len(code) == 2 && (code[0]+code[1])%2 == 0 {
				m.add(res.Prefix())
			}
		}
		report("half-the-countries", m)
		if err := writeOut(*out, m); err != nil {
			return err
		}
	case "topasn":
		per := map[uint]*merger{}
		for res := range r.Networks() {
			if err := res.Err(); err != nil {
				return err
			}
			total++
			var n uint
			if err := res.DecodePath(&n, "autonomous_system_number"); err != nil {
				return err
			}
			m := per[n]
			if m == nil {
				m = &merger{}
				per[n] = m
			}
			m.add(res.Prefix())
		}
		nums := make([]uint, 0, len(per))
		for n := range per {
			nums = append(nums, n)
		}
		slices.SortFunc(nums, func(a, b uint) int {
			return (len(per[b].four) + len(per[b].six)) - (len(per[a].four) + len(per[a].six))
		})
		fmt.Printf("as_numbers=%d\n", len(nums))
		for _, n := range nums[:min(*top, len(nums))] {
			report(fmt.Sprintf("top asn=%d", n), per[n])
		}
	default:
		return fmt.Errorf("mode %s", *mode)
	}
	fmt.Printf("mode=%s networks_walked=%d ms=%d %s\n", *mode, total, time.Since(t0).Milliseconds(), heapReport())
	fmt.Fprintln(os.Stderr)
	return nil
}
