package netdev

import (
	"strings"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/ipfam"
	"flintwall.org/flintwall/internal/schema/routing"
)

// drivesOf is what depends on a check and its state: every route that names it, a DHCP or
// PPP client's default among them, by whether the kernel has it now (inKernel; ok is false when
// that can't be known), and every other row that names it, by what the check's verdict does to it.
func drivesOf(e *schema.Effective, id, verdict string, inKernel func(rowID string) (in, ok bool)) []string {
	out := []string{}
	up := verdict == "up"
	word := func(yes, no string) string {
		if up {
			return yes
		}
		return no
	}
	for _, r := range ipfam.EffRoutes(e) {
		if r.Get("check").Str() != id {
			continue
		}
		what := "route " + r.Get("dst-address").Str() + " table " + tableNameOf(e, r.Get("routing-table").Str())
		if r.Owner != "" {
			what += " (" + r.Owner + ")"
		}
		state := "state unknown"
		if in, ok := inKernel(r.ID); ok {
			state = "out of the kernel"
			if in {
				state = "in the kernel"
			}
		}
		out = append(out, what+": "+state)
	}
	name := func(path, rowID string) string {
		if r, ok := e.Row(path, rowID); ok {
			for _, f := range []string{"name", "interface"} {
				if v := r.Get(f).Str(); v != "" {
					return v
				}
			}
		}
		return rowID
	}
	for _, ref := range schema.Referrers(e.Registry, e.Config, routing.Check.Path, id) {
		var state string
		switch {
		case ipfam.IsRoutePath(ref.Path):
			continue // listed above, with the kernel's word
		case ref.Path == routing.BGPPeerPath:
			state = word("enabled", "disabled")
		case ref.Field == "track-check" || ref.Field == "witness":
			state = word("healthy", "failing")
		default:
			state = word("kept", "withdrawn")
		}
		out = append(out, ref.Path+" "+name(ref.Path, ref.ID)+" "+ref.Field+": "+state)
	}
	// A shaper's rate-by-check names the check by its name, not its id.
	if c, ok := e.Row(routing.Check.Path, id); ok {
		for _, path := range e.Registry.Paths() {
			if o := e.Registry.Object(path); o == nil || o.Field("rate-by-check") == nil {
				continue
			}
			for _, r := range e.Rows(path) {
				for _, it := range r.Get("rate-by-check").Items() {
					if k, _, _ := strings.Cut(it.Str(), "="); k == c.Get("name").Str() {
						out = append(out, path+" "+name(path, r.ID)+" rate-by-check: "+word("its rate in use", "its rate not in use"))
					}
				}
			}
		}
	}
	return out
}
