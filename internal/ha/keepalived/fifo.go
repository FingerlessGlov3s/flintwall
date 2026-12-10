package keepalived

import (
	"fmt"
	"strconv"
	"strings"
)

// Event is one line keepalived wrote to vrrp_notify_fifo. The format is TYPE "NAME" STATE
// PRIORITY: INSTANCE or GROUP, the name in quotes, MASTER, BACKUP, FAULT, STOP or DELETED, and a
// priority for an instance. With notify_priority_changes, a priority change while master or backup
// is MASTER_PRIORITY or BACKUP_PRIORITY (keepalived's vrrp_notify.c; checked against a real FIFO in
// the first lab round).
type Event struct {
	Type     string // INSTANCE or GROUP
	Name     string // fw_<row id> for an instance, the sync group's name for a group
	State    string // master, backup, fault, stop, deleted
	Priority int    // -1 when the line has none
	// PriorityChange is set on a MASTER_PRIORITY or BACKUP_PRIORITY line: the state didn't change.
	PriorityChange bool
}

// ID is the row id an instance's event is about, or "" for a group or a name not made by
// InstanceName.
func (e Event) ID() string {
	if e.Type != "INSTANCE" || !strings.HasPrefix(e.Name, "fw_") {
		return ""
	}
	return strings.ToUpper(strings.TrimPrefix(e.Name, "fw_"))
}

// ParseEvent reads one FIFO line. A line it can't read is an error, never a guess.
func ParseEvent(line string) (Event, error) {
	line = strings.TrimSpace(line)
	typ, rest, ok := strings.Cut(line, " ")
	if !ok || (typ != "INSTANCE" && typ != "GROUP" && typ != "VS" && typ != "RS") {
		return Event{}, fmt.Errorf("not a keepalived notify line: %q", line)
	}
	if !strings.HasPrefix(rest, `"`) {
		return Event{}, fmt.Errorf("no quoted name: %q", line)
	}
	end := strings.Index(rest[1:], `"`)
	if end < 0 {
		return Event{}, fmt.Errorf("unterminated name: %q", line)
	}
	e := Event{Type: typ, Name: rest[1 : end+1], Priority: -1}
	fields := strings.Fields(rest[end+2:])
	if len(fields) == 0 {
		return Event{}, fmt.Errorf("no state: %q", line)
	}
	state := fields[0]
	if s, ok := strings.CutSuffix(state, "_PRIORITY"); ok {
		state, e.PriorityChange = s, true
	}
	switch state {
	case "MASTER", "BACKUP", "FAULT", "STOP", "DELETED":
		e.State = strings.ToLower(state)
	default:
		return Event{}, fmt.Errorf("unknown state %q: %q", fields[0], line)
	}
	if len(fields) > 1 {
		p, err := strconv.Atoi(fields[1])
		if err != nil || p < 0 || p > 255 {
			return Event{}, fmt.Errorf("bad priority %q: %q", fields[1], line)
		}
		e.Priority = p
	}
	return e, nil
}
