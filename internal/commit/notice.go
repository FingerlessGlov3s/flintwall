package commit

import (
	"time"
)

// Notice is a message for every open session: the CLI prints it at its prompt, and an API client
// reads it from /rest/status. The update flow's reboot countdown is one.
type Notice struct {
	ID   int       `json:"id"`
	Time time.Time `json:"time"`
	Text string    `json:"text"`
	// Until is when it stops being shown, so a notice nobody ended does not stay for ever.
	Until time.Time `json:"until"`
}

// PostNotice shows text to every open session until the time given, and returns its id. A zero
// until is ten minutes.
func (e *Engine) PostNotice(text string, until time.Time) int {
	e.noticeMu.Lock()
	defer e.noticeMu.Unlock()
	now := e.now().UTC()
	if until.IsZero() {
		until = now.Add(10 * time.Minute)
	}
	e.noticeID++
	e.notices = append(e.notices, Notice{ID: e.noticeID, Time: now, Text: text, Until: until.UTC()})
	if len(e.notices) > 16 {
		e.notices = e.notices[len(e.notices)-16:]
	}
	e.bus.publish(Event{Kind: "notice", Time: now, Detail: text})
	return e.noticeID
}

// EndNotice stops showing a notice.
func (e *Engine) EndNotice(id int) {
	e.noticeMu.Lock()
	defer e.noticeMu.Unlock()
	for i := range e.notices {
		if e.notices[i].ID == id {
			e.notices = append(e.notices[:i], e.notices[i+1:]...)
			return
		}
	}
}

// Notices are the ones still showing.
func (e *Engine) Notices() []Notice {
	e.noticeMu.Lock()
	defer e.noticeMu.Unlock()
	now := e.now()
	var out []Notice
	for _, n := range e.notices {
		if now.Before(n.Until) {
			out = append(out, n)
		}
	}
	return out
}
