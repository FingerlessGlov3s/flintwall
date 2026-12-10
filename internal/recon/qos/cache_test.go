package qos

import "testing"

// Many rows of a listing read a device once; a different device is its own read, a
// device that is not there is remembered as not there, and a clear (an apply) reads again.
func TestStatusRowsShareOneDeviceRead(t *testing.T) {
	reads := map[string]int{}
	saved := readDevice
	readDevice = func(name string) *DevState {
		reads[name]++
		if name == "gone0" {
			return nil
		}
		return &DevState{Name: name}
	}
	t.Cleanup(func() { readDevice = saved })
	s := New(Options{})
	for i := 0; i < 400; i++ {
		if d := s.device("eth0"); d == nil || d.Name != "eth0" {
			t.Fatalf("eth0: %v", d)
		}
		if s.device("gone0") != nil {
			t.Fatal("a device that is not there was found")
		}
	}
	if reads["eth0"] != 1 || reads["gone0"] != 1 {
		t.Fatalf("reads: %v", reads)
	}
	s.device("eth1")
	s.clearCache()
	s.device("eth0")
	if reads["eth0"] != 2 || reads["eth1"] != 1 {
		t.Errorf("after a clear: %v", reads)
	}
}
