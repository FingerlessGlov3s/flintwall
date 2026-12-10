package main

import (
	"bufio"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
)

// cmdAgg summarises result lines: "label [sub:] key=value ...", one line per run. For each label it
// prints the run count and, per key, the median and the spread. Lines that do not fit are skipped.
func cmdAgg(args []string) error {
	type group struct {
		keys []string
		vals map[string][]float64
		n    int
	}
	groups := map[string]*group{}
	var order []string
	for _, path := range args {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			t := strings.Fields(sc.Text())
			if len(t) < 2 || strings.HasPrefix(t[0], "#") || strings.Contains(t[0], "=") {
				continue
			}
			label := t[0]
			t = t[1:]
			if strings.HasSuffix(t[0], ":") {
				label += " " + t[0]
				t = t[1:]
			}
			var g *group
			for _, kv := range t {
				if strings.HasSuffix(kv, ":") {
					break
				}
				k, v, ok := strings.Cut(kv, "=")
				if !ok {
					continue
				}
				x, err := strconv.ParseFloat(v, 64)
				if err != nil {
					continue
				}
				if g == nil {
					if g = groups[label]; g == nil {
						g = &group{vals: map[string][]float64{}}
						groups[label] = g
						order = append(order, label)
					}
					g.n++
				}
				if _, seen := g.vals[k]; !seen {
					g.keys = append(g.keys, k)
				}
				g.vals[k] = append(g.vals[k], x)
			}
		}
		f.Close()
	}
	for _, l := range order {
		g := groups[l]
		var b strings.Builder
		fmt.Fprintf(&b, "%s n=%d", l, g.n)
		for _, k := range g.keys {
			v := g.vals[k]
			slices.Sort(v)
			med := v[len(v)/2]
			if len(v)%2 == 0 {
				med = (v[len(v)/2-1] + v[len(v)/2]) / 2
			}
			if v[0] == v[len(v)-1] {
				fmt.Fprintf(&b, " %s=%g", k, med)
			} else {
				fmt.Fprintf(&b, " %s=%g[%g..%g]", k, med, v[0], v[len(v)-1])
			}
		}
		fmt.Println(b.String())
	}
	return nil
}
