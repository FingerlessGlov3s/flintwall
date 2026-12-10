package store

import (
	"maps"

	"flintwall.org/flintwall/internal/schema"
)

// The retired set (A-1492): references of API token secrets that were rotated or revoked. A token whose
// secret's reference is in it never authenticates, whatever the configuration says, so a rollback can't
// bring a revoked or rotated token back. It is written and synced at once, with no commit, and the pair's
// replicator sends it, merged by union, so the peer retires the same secrets. A reference leaves it only
// when the collector has removed the secret itself, once no retained revision names it.

const retiredFile = "retired.set"

// Retirement reasons.
const (
	RetiredRotated = "rotated"
	RetiredRevoked = "revoked"
)

type retiredDoc struct {
	Refs map[string]string `json:"refs"`
}

// loadRetired is the set, read from disk the first time and kept after that: every token request
// asks it, and reading and parsing the file each time cost 0.1 to 0.6 ms as the set grew (A-2937). Every change goes through saveRetired, so what is kept is what is on disk. A read that
// fails is not kept, so the next ask reads again and a damaged file still fails closed. The caller
// holds mu, and must not change the map it gets.
func (s *Secrets) loadRetired() (map[string]string, error) {
	if s.retired != nil {
		return s.retired, nil
	}
	var d retiredDoc
	if _, err := s.dir.Load(retiredFile, &d); err != nil {
		return nil, err
	}
	if d.Refs == nil {
		d.Refs = map[string]string{}
	}
	s.retired = d.Refs
	return d.Refs, nil
}

// saveRetired writes a new set and syncs it, and keeps it once it is on disk. The caller holds mu.
func (s *Secrets) saveRetired(next map[string]string) error {
	if err := s.dir.Save(retiredFile, retiredDoc{Refs: next}); err != nil {
		s.retired = nil // read again: what is on disk is not known
		return err
	}
	s.retired = next
	return nil
}

// Retire adds a reference to the retired set and syncs it. The reason is rotated or revoked. An
// existing entry keeps its first reason.
func (s *Secrets) Retire(ref, reason string) error {
	return s.MergeRetired(map[string]string{ref: reason})
}

// MergeRetired adds the entries it doesn't have, by union. It is how the peer's set arrives.
func (s *Secrets) MergeRetired(in map[string]string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, err := s.loadRetired()
	if err != nil {
		return err
	}
	next := maps.Clone(cur)
	changed := false
	for ref, why := range in {
		if !schema.ValidSecretRef(ref) {
			continue
		}
		if _, ok := next[ref]; !ok {
			next[ref], changed = why, true
		}
	}
	if !changed {
		return nil
	}
	return s.saveRetired(next)
}

// RetiredReason says why a reference is retired, or "" when it isn't. A set that can't be read counts
// every reference as retired, so a damaged file fails closed.
func (s *Secrets) RetiredReason(ref string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, err := s.loadRetired()
	if err != nil {
		return RetiredRevoked
	}
	return cur[ref]
}

// RetiredSet is a copy of the set, for the replicator.
func (s *Secrets) RetiredSet() map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, err := s.loadRetired()
	if err != nil {
		return nil
	}
	out := make(map[string]string, len(cur))
	for k, v := range cur {
		out[k] = v
	}
	return out
}

// dropRetired removes references whose secrets have been collected. The caller holds mu.
func (s *Secrets) dropRetired(removed []string) {
	if len(removed) == 0 {
		return
	}
	cur, err := s.loadRetired()
	if err != nil || len(cur) == 0 {
		return
	}
	next := maps.Clone(cur)
	n := 0
	for _, ref := range removed {
		if _, ok := next[ref]; ok {
			delete(next, ref)
			n++
		}
	}
	if n > 0 {
		_ = s.saveRetired(next)
	}
}
