package qos

import (
	"errors"
	"fmt"
	"testing"

	"github.com/vishvananda/netlink"
)

// Only "no such link" means the link is gone and the row waits. Any other error from the
// lookup is the step's failure, so it is neither recorded as done nor shown as applied.
func TestApplyLinkLookupErrors(t *testing.T) {
	was := linkByName
	defer func() { linkByName = was }()
	s := New(Options{})
	step := step{Do: "unroot", Dev: "eth9"}

	// The control: a link that isn't there is not an error.
	linkByName = func(string) (netlink.Link, error) { return nil, netlink.LinkNotFoundError{} }
	if err := s.apply(step); err != nil {
		t.Errorf("a missing link is an error: %v", err)
	}
	// Wrapped, it is still a missing link.
	linkByName = func(string) (netlink.Link, error) { return nil, fmt.Errorf("lookup: %w", netlink.LinkNotFoundError{}) }
	if err := s.apply(step); err != nil {
		t.Errorf("a wrapped missing link is an error: %v", err)
	}
	// Anything else is reported, with the device it was about.
	boom := errors.New("netlink receive: no buffer space")
	linkByName = func(string) (netlink.Link, error) { return nil, boom }
	err := s.apply(step)
	if !errors.Is(err, boom) {
		t.Fatalf("a netlink failure was swallowed: %v", err)
	}
	if got := err.Error(); got[:4] != "eth9" {
		t.Errorf("the error doesn't name the device: %q", got)
	}
}

// The same rule holds when a new default qdisc is put on each interface.
func TestDefaultQdiscLinkLookupErrors(t *testing.T) {
	was := linkByName
	defer func() { linkByName = was }()
	s := New(Options{})
	boom := errors.New("netlink receive: no buffer space")
	linkByName = func(string) (netlink.Link, error) { return nil, boom }
	// WriteDefaultQdisc needs the first namespace's sysctl, so only the lookup is exercised: with
	// nothing to write the step still has to reach it. It does when Reset names a device.
	err := s.applyResets([]string{"eth9"})
	if !errors.Is(err, boom) {
		t.Fatalf("a netlink failure was swallowed: %v", err)
	}
	linkByName = func(string) (netlink.Link, error) { return nil, netlink.LinkNotFoundError{} }
	if err := s.applyResets([]string{"eth9"}); err != nil {
		t.Errorf("a missing link is an error: %v", err)
	}
}
