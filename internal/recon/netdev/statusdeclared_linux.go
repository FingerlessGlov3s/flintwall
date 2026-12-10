//go:build linux

package netdev

import (
	"sync"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
)

var (
	declaredOnce sync.Once
	declared     map[string]map[string]bool
)

// holdToSchema leaves out of a status what its object does not declare, and a hardware address the type
// refuses, such as the all-zero one a loopback or a tunnel has: the common read gives every link the same
// keys, and a client is told only of the fields it can type (A-3462). A key the core would have removed as
// undeclared is not sent in the first place.
func holdToSchema(path string, out map[string]any) map[string]any {
	declaredOnce.Do(func() {
		declared = map[string]map[string]bool{}
		for _, o := range all.Objects() {
			set := map[string]bool{}
			for _, f := range o.Status {
				set[f.Name] = true
			}
			declared[o.Path] = set
		}
	})
	set := declared[path]
	if set == nil {
		return out
	}
	for k, v := range out {
		if !set[k] {
			delete(out, k)
			continue
		}
		switch k {
		case "mac-address", "orig-mac-address", "peer-mac-address":
			if s, ok := v.(string); ok {
				if _, err := schema.MAC.Normalize(s); err != nil {
					delete(out, k)
				}
			}
		}
	}
	return out
}
