package qos

import (
	"sync"
	"time"

	"flintwall.org/flintwall/internal/schema"
)

// statusKeep is how long one read of a device, or one build of the wanted trees, answers the rows of
// a status listing. A listing of 200 classes reads the device once, not 400 times, as each read is a
// full dump of the qdiscs, a class dump, three filter lists and the queue files. An apply
// clears it, so a read after a commit is never older than the commit.
const statusKeep = time.Second

// readDevice is ReadDevice; tests replace it.
var readDevice = ReadDevice

type devRead struct {
	at time.Time
	d  *DevState
}

type statusCache struct {
	mu    sync.Mutex
	devs  map[string]devRead
	e     *schema.Effective
	built Desired
	at    time.Time
}

// device is ReadDevice, kept for statusKeep.
func (s *Subsystem) device(name string) *DevState {
	c := &s.cache
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if r, ok := c.devs[name]; ok && now.Sub(r.at) < statusKeep && !now.Before(r.at) {
		return r.d
	}
	d := readDevice(name)
	if c.devs == nil {
		c.devs = map[string]devRead{}
	}
	c.devs[name] = devRead{now, d}
	return d
}

// desiredFor is Build of the config a listing reads, kept while the same config is asked for.
func (s *Subsystem) desiredFor(e *schema.Effective, in Input) Desired {
	c := &s.cache
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if c.e == e && now.Sub(c.at) < statusKeep && !now.Before(c.at) {
		return c.built
	}
	c.built, c.e, c.at = Build(e, in), e, now
	return c.built
}

func (s *Subsystem) clearCache() {
	s.cache.mu.Lock()
	s.cache.devs, s.cache.e = nil, nil
	s.cache.mu.Unlock()
}
