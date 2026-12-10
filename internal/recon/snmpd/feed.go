package snmpd

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// FeedInterval is how often the values the core-state status programs answer with are written, and a
// program answers "none" for a value older than FeedStale: a core that has stopped feeding does not
// leave a poller reading its last word.
const (
	FeedInterval = 10 * time.Second
	FeedStale    = 60 // seconds
)

// FeedUnreadable is what a fed value says when the status behind it could not be read, so a poller can
// tell that from a value that is not there, which a program answers as none.
const FeedUnreadable = "unreadable"

// Feeds are the core's own statuses, each read when asked: the alarms raised and acknowledged, the
// update flow's state, the NTP offset, and this box's role in a pair. A feed that cannot say returns
// "" and its program answers "none".
type Feeds struct {
	Alarms    func() (raised, acknowledged int)
	Update    func() string
	NTPOffset func() string
	HARole    func() string
}

// feedPrograms are the status programs that read a fed value, with the name of the file they read.
var feedPrograms = map[string]bool{"alarms": true, "update-state": true, "ntp-offset": true, "ha-role": true}

// SetFeeds gives the subsystem the statuses to serve. It is called once the engine is up.
func (s *Subsystem) SetFeeds(f Feeds) {
	s.feedMu.Lock()
	s.feeds = f
	s.feedMu.Unlock()
}

func (s *Subsystem) feedDir() string { return filepath.Join(s.o.Dir, "feed") }

// feedWanted is true when a status program that reads a fed value is configured.
func (s *Subsystem) wantsFeeds(names []string) bool {
	for _, n := range names {
		if feedPrograms[n] {
			return true
		}
	}
	return false
}

// RunFeeds writes the fed values every FeedInterval while a program that reads one is configured,
// until ctx ends.
func (s *Subsystem) RunFeeds(ctx context.Context) {
	t := time.NewTicker(FeedInterval)
	defer t.Stop()
	for {
		s.WriteFeeds()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// WriteFeeds writes the values once, for the programs configured, and removes the files of those
// that are not.
func (s *Subsystem) WriteFeeds() {
	s.feedMu.Lock()
	f, want := s.feeds, s.feedNames
	s.feedMu.Unlock()
	dir := s.feedDir()
	if !s.wantsFeeds(want) {
		os.RemoveAll(dir)
		return
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return
	}
	val := map[string]string{}
	if f.Alarms != nil {
		r, a := f.Alarms()
		val["alarms"] = fmt.Sprintf("%d %d", r, a)
	}
	if f.Update != nil {
		val["update-state"] = f.Update()
	}
	if f.NTPOffset != nil {
		val["ntp-offset"] = f.NTPOffset()
	}
	if f.HARole != nil {
		val["ha-role"] = f.HARole()
	}
	for name := range feedPrograms {
		path := filepath.Join(dir, name)
		v := strings.TrimSpace(strings.ReplaceAll(val[name], "\n", " "))
		if v == "" || !slices.Contains(want, name) {
			os.Remove(path)
			continue
		}
		// Written every time, even unchanged: the file's age is how a poller can tell the value is live.
		if err := writeFile(path, []byte(v+"\n"), 0o644); err != nil {
			slog.Warn("writing a status value for snmp", "program", name, "error", err)
		}
	}
}
