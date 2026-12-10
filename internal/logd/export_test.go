package logd

import "context"

// Flush sends what the shipper holds now, for tests outside the package.
func (s *Shipper) Flush(ctx context.Context) { s.flush(ctx) }

// Held is how many entries the shipper holds.
func (s *Shipper) Held() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.q)
}
