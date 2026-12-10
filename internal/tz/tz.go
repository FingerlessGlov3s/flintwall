// Package tz is the box's time zone, read in one place for every schedule and displayed time. Go's own
// time.Local is read once at start and would not see the zone change, so this re-reads the zone file
// at most every ten seconds (A-1421).
package tz

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// ZoneDir is where the zone database is in the image.
const ZoneDir = "/usr/share/zoneinfo"

// Validate says whether name is a zone in dir's database. A name is the path below the database, so
// anything that could leave it is refused before the filesystem is asked.
func Validate(dir, name string) error {
	if name == "" || strings.HasPrefix(name, "/") || strings.Contains(name, "..") || strings.ContainsAny(name, "\\\x00 ") {
		return errors.New("not a zone name")
	}
	st, err := os.Stat(filepath.Join(dir, filepath.FromSlash(name)))
	if err != nil || st.IsDir() {
		return errors.New("not in the installed zone database")
	}
	b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name)))
	if err != nil || len(b) < 4 || string(b[:4]) != "TZif" {
		return errors.New("not a zone file")
	}
	return nil
}

// Reader reads the zone from a file, re-reading it after TTL.
type Reader struct {
	// Path is the zone file, normally /etc/localtime. Empty reads TZ only.
	Path string
	// TTL is how long a read is kept: ten seconds when zero.
	TTL time.Duration
	// Now is the clock the TTL is measured on.
	Now func() time.Time

	mu  sync.Mutex
	at  time.Time
	loc *time.Location
}

var std = &Reader{Path: "/etc/localtime"}

// Local is the box's zone: TZ if set, else /etc/localtime, else UTC.
func Local() *time.Location { return std.Location() }

// Location is the zone now, from TZ when it is set (the old behaviour tests and the daemon rely on),
// else the file, else UTC.
func (r *Reader) Location() *time.Location {
	now := time.Now
	if r.Now != nil {
		now = r.Now
	}
	ttl := r.TTL
	if ttl == 0 {
		ttl = 10 * time.Second
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.loc != nil && now().Sub(r.at) < ttl && now().Sub(r.at) >= 0 {
		return r.loc
	}
	r.at, r.loc = now(), r.read()
	return r.loc
}

func (r *Reader) read() *time.Location {
	if tz, set := os.LookupEnv("TZ"); set {
		tz = strings.TrimPrefix(tz, ":")
		switch {
		case tz == "":
			return time.UTC
		case strings.HasPrefix(tz, "/"):
			if b, err := os.ReadFile(tz); err == nil {
				if loc, err := time.LoadLocationFromTZData(tz, b); err == nil {
					return loc
				}
			}
			return time.UTC
		default:
			if loc, err := time.LoadLocation(tz); err == nil {
				return loc
			}
			return time.UTC
		}
	}
	if r.Path != "" {
		if b, err := os.ReadFile(r.Path); err == nil {
			if loc, err := time.LoadLocationFromTZData("Local", b); err == nil {
				return loc
			}
		}
	}
	return time.UTC
}

// Next is the first moment after from at which loc's offset changes, and the offset it changes to, or
// false when there is none within about two years (a zone without daylight saving).
func Next(loc *time.Location, from time.Time) (time.Time, int, bool) {
	_, off := from.In(loc).Zone()
	step := 6 * time.Hour
	lo := from
	for t := from.Add(step); t.Before(from.Add(800 * 24 * time.Hour)); t = t.Add(step) {
		if _, o := t.In(loc).Zone(); o != off {
			hi := t
			for hi.Sub(lo) > time.Second {
				mid := lo.Add(hi.Sub(lo) / 2)
				if _, o := mid.In(loc).Zone(); o != off {
					hi = mid
				} else {
					lo = mid
				}
			}
			_, o := hi.In(loc).Zone()
			return hi.Truncate(time.Second), o, true
		}
		lo = t
	}
	return time.Time{}, 0, false
}
