package netdev

import "sync"

// wgSnapshot is one read of the links and every WireGuard device, shared by all the peers a
// refresh pass finds due. Each peer used to read both for itself: with 300 tunnels of 3
// hostname peers due together that was 900 reads of 14 ms each, 12.6 s, against one (measured with
// TestWGRefreshReadCost). A peer is looked up in the snapshot as it was when the pass first needed
// it, which is as true as the read each peer made a moment before its own lookup.
type wgSnapshot struct {
	read func() (map[string]WGDevice, error)
	once sync.Once
	devs map[string]WGDevice
	err  error
}

func newWGSnapshot(read func() (map[string]WGDevice, error)) *wgSnapshot {
	return &wgSnapshot{read: read}
}

// get reads on the first call and answers every later one from that read, error included.
func (w *wgSnapshot) get() (map[string]WGDevice, error) {
	w.once.Do(func() { w.devs, w.err = w.read() })
	return w.devs, w.err
}
