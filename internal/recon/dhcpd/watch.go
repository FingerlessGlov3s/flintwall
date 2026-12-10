package dhcpd

import (
	"context"
	"os"
	"time"
)

// watchKea notices a Kea that has stopped, every second. One the core started tells it when it
// exits, but one it took over after a restart isn't its child, so nothing would.
func (s *Subsystem) watchKea(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	was := [2]bool{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		for i, p := range s.procs {
			_, up := p.running()
			// Only a Kea that should run: one with a config written for it.
			_, err := os.Stat(p.confPath())
			if was[i] && !up && err == nil {
				select {
				case s.kick <- struct{}{}:
				default:
				}
			}
			was[i] = up
		}
	}
}
