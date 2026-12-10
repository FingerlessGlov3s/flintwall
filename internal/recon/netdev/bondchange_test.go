package netdev

import (
	"errors"
	"reflect"
	"testing"
)

// The order is checked against what a bond change must do, not against the code: the
// bond is down before any member leaves, a released member always comes back, a member whose
// release failed is not "put back", and nothing is written to a bond that is half emptied.
func TestChangeEmptiedAlwaysPutsBackWhatItReleased(t *testing.T) {
	a, b, c := LinkInfo{Name: "eth1", Index: 3}, LinkInfo{Name: "eth2", Index: 4}, LinkInfo{Name: "eth3", Index: 5}
	boom := errors.New("busy")
	run := func(failDown bool, failRelease string, failWrite bool) ([]string, error) {
		var calls []string
		err := changeEmptied([]LinkInfo{a, b, c}, bondSteps{
			down: func() error {
				calls = append(calls, "down")
				if failDown {
					return boom
				}
				return nil
			},
			release: func(m LinkInfo) error {
				calls = append(calls, "release "+m.Name)
				if m.Name == failRelease {
					return boom
				}
				return nil
			},
			write: func() error {
				calls = append(calls, "write")
				if failWrite {
					return boom
				}
				return nil
			},
			rejoin: func(ms []LinkInfo) error {
				s := "rejoin"
				for _, m := range ms {
					s += " " + m.Name
				}
				calls = append(calls, s)
				return nil
			},
		})
		return calls, err
	}
	cases := []struct {
		name        string
		failDown    bool
		failRelease string
		failWrite   bool
		want        []string
		wantErr     bool
	}{
		{"all goes well", false, "", false, []string{"down", "release eth1", "release eth2", "release eth3", "write", "rejoin eth1 eth2 eth3"}, false},
		{"the second release fails", false, "eth2", false, []string{"down", "release eth1", "release eth2", "rejoin eth1"}, true},
		{"the first release fails", false, "eth1", false, []string{"down", "release eth1"}, true},
		{"the write is refused", false, "", true, []string{"down", "release eth1", "release eth2", "release eth3", "write", "rejoin eth1 eth2 eth3"}, true},
		{"the bond will not go down", true, "", false, []string{"down"}, true},
	}
	for _, c := range cases {
		got, err := run(c.failDown, c.failRelease, c.failWrite)
		if !reflect.DeepEqual(got, c.want) || (err != nil) != c.wantErr {
			t.Errorf("%s: calls %v, err %v; want %v, error %v", c.name, got, err, c.want, c.wantErr)
		}
		if c.wantErr && !errors.Is(err, boom) {
			t.Errorf("%s: the cause is lost: %v", c.name, err)
		}
	}
}
