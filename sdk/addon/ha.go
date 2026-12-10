package addon

import "encoding/json"

// HAEvent is the event that carries the box's HA role.
const HAEvent = "system.ha.state"

// MayPublish says whether a box may publish to the outside (DNS records, port map entries) given the
// state of the system.ha.state event: only the active box of a pair does, and a box with no HA
// (role "disabled") is its own active box. A state with no box item, or a role that is anything else
// (standby, fault, mixed, or one this code does not know), is not, so a box whose role cannot be read
// stays quiet (fail closed); the role is returned for the status line.
func MayPublish(state map[string]json.RawMessage) (publish bool, role string) {
	raw, ok := state["box"]
	if !ok {
		return false, ""
	}
	var b struct {
		Role string `json:"role"`
	}
	if json.Unmarshal(raw, &b) != nil {
		return false, ""
	}
	return b.Role == "active" || b.Role == "disabled", b.Role
}
