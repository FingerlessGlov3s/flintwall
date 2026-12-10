package replica

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

// An entry's end is counted from the receiving box's clock, so a standby whose clock is two hours
// ahead holds a lease the active gave one hour to run, as a standby on the same clock does. Behind by two
// hours it does not hold it for three hours. The entry crosses as JSON, as it does on the stream. The expiry
// itself is still honoured: after the hour the entry is gone on the receiver, by its own clock.
// An alias entry (IPv6 key) and a lease (IPv4 key) cover both families' keys.
func TestEntryEndIsCountedOnTheReceiversClock(t *testing.T) {
	for _, skew := range []time.Duration{0, 2 * time.Hour, -2 * time.Hour} {
		a := time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)
		b := a.Add(skew)
		src := NewRuntime(func() int { return 1 }, func() time.Time { return a })
		dst := NewRuntime(func() int { return 1 }, func() time.Time { return b })
		src.Rate = 10
		src.Put("dhcp4-lease", "192.0.2.9", []byte("v4"), a.Add(time.Hour))
		src.Put("alias-entry", "blocked:2001:db8::9", []byte("v6"), a.Add(time.Hour))
		raw, err := json.Marshal(src.Take())
		if err != nil {
			t.Fatal(err)
		}
		var got []Entry
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		if _, err := dst.Receive(context.Background(), got); err != nil {
			t.Fatal(err)
		}
		if n := len(dst.Held("dhcp4-lease")) + len(dst.Held("alias-entry")); n != 2 {
			t.Errorf("skew %v: %d of 2 live entries held", skew, n)
		}
		// Past the hour on the receiver's own clock they are gone.
		b = b.Add(time.Hour + time.Second)
		if n := len(dst.Held("dhcp4-lease")) + len(dst.Held("alias-entry")); n != 0 {
			t.Errorf("skew %v: %d entries held an hour later", skew, n)
		}
	}
}
