//go:build linux

package qos

import (
	"errors"
	"testing"

	"github.com/vishvananda/netlink"
)

// DelRedirect keeps clsact, and says why, when it could not list the filters on it, as a count
// of 0 for want of an answer would remove every filter another owner has there. Removing clsact itself
// needs a kernel, so the control (a listing that worked and found others) is the one that touches no qdisc.
func TestClsactIsKeptWhenItsFiltersCouldNotBeRead(t *testing.T) {
	saved := readFilters
	t.Cleanup(func() { readFilters = saved })
	link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "eth0", Index: 7}}

	readFilters = func(netlink.Link, bool) ([]FilterState, int, error) {
		return nil, 0, errors.New("dump interrupted")
	}
	if err := dropClsactIfAlone(link); err == nil {
		t.Error("clsact was dropped on a listing that failed, or the failure was lost")
	}
	readFilters = func(netlink.Link, bool) ([]FilterState, int, error) { return nil, 2, nil }
	if err := dropClsactIfAlone(link); err != nil {
		t.Errorf("control: another owner's filters on it: %v", err)
	}
}
