package box

import (
	"context"
	"fmt"
	"slices"
)

// ListenerPath is the core's view of the listening sockets and the zones that reach them.
const ListenerPath = "/firewall/listener"

// ListenerSet is what the trial keeps of /firewall/listener: every socket by id with its exposure,
// and the exposed ones as "id -> zone", one for each zone (UPD-LISTEN-1). A UDP socket on a
// port in the ephemeral range is a client's, not a service, and its port changes at every boot, so
// it's left out of both.
func ListenerSet(rows []map[string]any) (ids map[string]string, exposed []string, err error) {
	ids = map[string]string{}
	for _, r := range rows {
		id, _ := r["name"].(string)
		exposure, _ := r["exposure"].(string)
		if id == "" || exposure == "" {
			return nil, nil, fmt.Errorf("a listener row with no name or exposure: %v", r)
		}
		if eph, _ := r["ephemeral"].(bool); eph && r["protocol"] == "udp" {
			continue
		}
		ids[id] = exposure
		if exposure != "exposed" {
			continue
		}
		zs, _ := r["exposed-to"].([]any)
		if len(zs) == 0 {
			return nil, nil, fmt.Errorf("listener %s is exposed to no zone", id)
		}
		for _, z := range zs {
			exposed = append(exposed, fmt.Sprintf("%s -> %v", id, z))
		}
	}
	slices.Sort(exposed)
	return ids, exposed, nil
}

// ReadListeners asks the core for the listener set.
func ReadListeners(ctx context.Context, c Core) (ids map[string]string, exposed []string, err error) {
	rows, err := c.Rows(ctx, ListenerPath)
	if err != nil {
		return nil, nil, err
	}
	return ListenerSet(rows)
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
