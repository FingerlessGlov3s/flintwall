//go:build linux

package l2tp

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	gol2tp "github.com/katalix/go-l2tp/l2tp"

	"flintwall.org/flintwall/internal/recon/ppp"
)

// A Close the library never finishes leaves the socket bound, so it is closed from outside.
type fakeTunnel struct {
	block   chan struct{}
	sockets atomic.Int32
}

func (f *fakeTunnel) NewSession(string, *gol2tp.SessionConfig) (gol2tp.Session, error) {
	return nil, nil
}
func (f *fakeTunnel) Close() {
	if f.block != nil {
		<-f.block
	}
}
func (f *fakeTunnel) CloseSocket() error { f.sockets.Add(1); return nil }

func TestAStuckCloseClosesTheSocketFromOutside(t *testing.T) {
	stuck := &fakeTunnel{block: make(chan struct{})}
	defer close(stuck.block)
	closeTunnel(context.Background(), stuck, 50*time.Millisecond)
	if stuck.sockets.Load() != 1 {
		t.Errorf("a Close that never returned left the socket open (%d closes)", stuck.sockets.Load())
	}
	// Control: a Close that returns leaves the socket to the library.
	fine := &fakeTunnel{}
	closeTunnel(context.Background(), fine, time.Second)
	if fine.sockets.Load() != 0 {
		t.Errorf("a Close that returned had its socket closed from outside")
	}
}

// The same, through the dial's own failure path. A server that never answers, with a Close
// that never comes back: the dial fails, and the socket was closed from outside. The control is a
// Close that returns, which leaves the socket to the library. Both families of underlay, each with its
// control, and the tunnel is asked of the address given, in its family's form (the IPv6 leg
// had no control and never read the address). The tunnel is a fake behind the NewTunnel seam, so no
// socket of either family is opened here: that half is the lab's.
func TestADialThatFailsClosesAStuckTunnelsSocket(t *testing.T) {
	for _, c := range []struct{ addr, peer string }{{"192.0.2.1", "192.0.2.1:1701"}, {"2001:db8::1", "[2001:db8::1]:1701"}} {
		for _, stuck := range []bool{true, false} {
			ft := &fakeTunnel{}
			if stuck {
				ft.block = make(chan struct{})
			}
			var asked string
			d := New(nil)
			d.NewTunnel = func(_ *gol2tp.Context, _ string, cfg *gol2tp.TunnelConfig) (gol2tp.Tunnel, error) {
				asked = cfg.Peer
				return ft, nil
			}
			spec := &ppp.Spec{Name: "l2", L2TP: &ppp.L2TPSpec{MaxRetries: 1}}
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			_, _, _, err := d.dialOne(ctx, nil, spec, netip.MustParseAddr(c.addr), func(string, string) {})
			cancel()
			if err == nil {
				t.Fatalf("%s stuck=%v: the dial of a silent server succeeded", c.addr, stuck)
			}
			if asked != c.peer {
				t.Errorf("%s stuck=%v: the tunnel was asked of %q, want %q", c.addr, stuck, asked, c.peer)
			}
			want := int32(0)
			if stuck {
				want = 1
				close(ft.block)
			}
			if ft.sockets.Load() != want {
				t.Errorf("%s stuck=%v: %d socket closes from outside, want %d", c.addr, stuck, ft.sockets.Load(), want)
			}
		}
	}
}
