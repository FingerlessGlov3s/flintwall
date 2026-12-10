package cli

import "fmt"

// alarmDoc is /rest/alarm, as the login summary reads it.
type alarmDoc struct {
	Alarms []struct {
		Kind, Detail string
		Ack          *struct{} `json:"ack"`
		NotReadSince string    `json:"not-read-since"`
	} `json:"alarms"`
}

// alarmLines are the lines of the login summary for the alarms. An acknowledged alarm is left out of
// the list and counted in a line of its own, so it is not forgotten; one whose source could not be
// read says since when.
func alarmLines(doc alarmDoc) []string {
	var out []string
	muted := 0
	for _, a := range doc.Alarms {
		if a.Ack != nil {
			muted++
			continue
		}
		old := ""
		if a.NotReadSince != "" && a.NotReadSince[:min(4, len(a.NotReadSince))] != "0001" {
			old = " (not read since " + a.NotReadSince + ")"
		}
		out = append(out, fmt.Sprintf("ALARM %s: %s%s", a.Kind, a.Detail, old))
	}
	if muted > 0 {
		out = append(out, fmt.Sprintf("%d acknowledged alarm(s) not shown: /system/health", muted))
	}
	return out
}
