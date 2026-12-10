package commit

import (
	"strings"

	"flintwall.org/flintwall/internal/metrics"
	"flintwall.org/flintwall/internal/schema"
)

// TrafficHistory is the on-box traffic history (D-10, A-4320), nil when the daemon keeps none.
func (e *Engine) TrafficHistory() *metrics.Store { return e.opts.TrafficHistory }

// TrafficLink says which kernel link an interface row of path is, for a read of its history by an actor who may
// read path (A-4321). The row must be in the running config under path, so read access to one interface type does
// not read another's traffic by naming it. An Ethernet row with no name is its default name, as its status reads it.
// /interface, the view of every interface the kernel has, reads any name: who may read it sees every interface's
// status already, a PPP session's and a container's host end too, which no config row names.
func (e *Engine) TrafficLink(a Actor, path, name string) (string, error) {
	if (path != "/interface" && !strings.HasPrefix(path, "/interface/")) || e.reg.Object(path) == nil {
		return "", &Error{Kind: ErrNotFound, Problems: []schema.Problem{{Severity: schema.SevError, Code: "E-METRICS-1", Rule: "metrics", Path: path,
			Message: "the traffic history is kept for interfaces: " + path + " is not an interface type"}}}
	}
	if !a.CanRead(path) {
		return "", &Error{Kind: ErrForbidden, Problems: []schema.Problem{{Severity: schema.SevError, Code: "E-METRICS-2", Rule: "metrics", Path: path,
			Message: "you can't read " + path}}}
	}
	if path == "/interface" && name != "" {
		return name, nil
	}
	_, cfg := e.Running()
	if cfg != nil {
		for _, r := range cfg.Rows(path) {
			n := r.Get("name").Str()
			if n == "" {
				n = r.Get("default-name").Str()
			}
			if n == name && name != "" {
				return name, nil
			}
		}
	}
	return "", &Error{Kind: ErrNotFound, Problems: []schema.Problem{{Severity: schema.SevError, Code: "E-METRICS-3", Rule: "metrics", Path: path,
		Message: "no interface " + name + " in " + path + "'s configuration: an interface the kernel has with no row there is read with path=/interface"}}}
}
