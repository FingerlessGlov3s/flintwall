package ppp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

// RTTMagic starts pppd's lcp-rtt-file, and each echo's stamp.
const RTTMagic = 0x19450425

// RTT is what the round trip file says.
type RTT struct {
	Last, Avg, Worst time.Duration
	Lost             int // echoes lost, in the 5 minutes, as the elements count them
	Samples          int
	At               time.Time
}

// ParseRTT reads pppd 2.5.3's lcp-rtt-file, measured: a 16-byte header of the magic, a status
// word, the word offset of the newest element in the ring and the echo interval, then 8-byte
// elements of a time in seconds and a word whose top byte counts echoes lost and whose low 24
// bits are the round trip in microseconds, all big-endian. It sums the 5 minutes up to the newest.
func ParseRTT(b []byte) (RTT, error) {
	var r RTT
	if len(b) < 24 {
		return r, errors.New("too short")
	}
	if binary.BigEndian.Uint32(b) != RTTMagic {
		return r, errors.New("not an LCP round trip file")
	}
	ring := b[16:]
	n := len(ring) / 8
	pos := int(binary.BigEndian.Uint32(b[8:])) / 2
	if pos < 0 || pos >= n {
		return r, fmt.Errorf("newest element %d is outside the ring of %d", pos, n)
	}
	el := func(i int) (uint32, uint32) {
		o := i * 8
		return binary.BigEndian.Uint32(ring[o:]), binary.BigEndian.Uint32(ring[o+4:])
	}
	newest, w := el(pos)
	if newest == 0 {
		return r, errors.New("no echo answered yet")
	}
	r.At = time.Unix(int64(newest), 0)
	r.Last = time.Duration(w&0xffffff) * time.Microsecond
	var sum time.Duration
	for i := 0; i < n; i++ {
		t, v := el((pos - i + n) % n)
		if t == 0 || newest-t > 300 || t > newest {
			if t != 0 && t <= newest {
				break
			}
			continue
		}
		rtt := time.Duration(v&0xffffff) * time.Microsecond
		r.Lost += int(v >> 24)
		r.Samples++
		sum += rtt
		if rtt > r.Worst {
			r.Worst = rtt
		}
	}
	if r.Samples > 0 {
		r.Avg = sum / time.Duration(r.Samples)
	}
	return r, nil
}

// String is how status shows it.
func (r RTT) String() string {
	return fmt.Sprintf("last %dus, average %dus, worst %dus over 5 minutes, %d samples, %d lost", r.Last.Microseconds(), r.Avg.Microseconds(), r.Worst.Microseconds(), r.Samples, r.Lost)
}
