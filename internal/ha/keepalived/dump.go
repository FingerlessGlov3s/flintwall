package keepalived

import (
	"strings"
)

// ParseDump reads each VRRP instance's state from keepalived's data dump, the file SIGUSR1 makes
// (state_dump_file): an instance is a " VRRP Instance = <name>" line, and its state the first
// "State = " line after it, MASTER, BACKUP, FAULT, INIT or STOP (keepalived 2.4.3's
// vrrp_data.c, and the lab's dump in testdata). The result is by row id, as Event.ID has it, in
// the FIFO's lower case; a state it doesn't know is left out, never guessed.
func ParseDump(text string) map[string]string {
	out := map[string]string{}
	name := ""
	for _, l := range strings.Split(text, "\n") {
		t := strings.TrimSpace(l)
		if v, ok := strings.CutPrefix(t, "VRRP Instance = "); ok {
			name = strings.TrimSpace(v)
			continue
		}
		if name == "" {
			continue
		}
		if v, ok := strings.CutPrefix(t, "State = "); ok {
			switch st := strings.TrimSpace(v); st {
			case "MASTER", "BACKUP", "FAULT", "INIT", "STOP":
				if id := (Event{Type: "INSTANCE", Name: name}).ID(); id != "" {
					out[id] = strings.ToLower(st)
				}
			}
			name = ""
		}
	}
	return out
}
