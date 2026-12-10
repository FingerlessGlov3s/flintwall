package platform

import (
	"strconv"
	"strings"
	"sync"
	"time"
)

// cpuUsageMinInterval is the shortest span a usage figure is worked out over (A-4723). A read sooner than this
// after the last sample gets that sample's answer, so frequent readers see a steady figure and the box does
// no extra work for them. There is no timer: the figure is computed on the read, from /proc/stat.
const cpuUsageMinInterval = time.Second

// cpuTicks is one line of /proc/stat: the time the processor spent busy and in all, in the kernel's ticks.
// Guest time is already inside user and nice, so it is not added again.
type cpuTicks struct{ busy, all uint64 }

// cpuSample is the counters of the whole box and of each processor at one moment.
type cpuSample struct {
	total cpuTicks
	cores []cpuTicks
}

// parseCPUStat reads the "cpu" and "cpuN" lines of /proc/stat. Idle and iowait are not busy time.
func parseCPUStat(text string) (cpuSample, bool) {
	var out cpuSample
	have := false
	for _, l := range strings.Split(text, "\n") {
		f := strings.Fields(l)
		if len(f) < 5 || !strings.HasPrefix(f[0], "cpu") {
			continue
		}
		var v [8]uint64
		for i := 0; i < 8 && i+1 < len(f); i++ {
			n, err := strconv.ParseUint(f[i+1], 10, 64)
			if err != nil {
				return cpuSample{}, false
			}
			v[i] = n
		}
		// user nice system idle iowait irq softirq steal
		all := v[0] + v[1] + v[2] + v[3] + v[4] + v[5] + v[6] + v[7]
		t := cpuTicks{busy: all - v[3] - v[4], all: all}
		if f[0] == "cpu" {
			out.total, have = t, true
		} else {
			out.cores = append(out.cores, t)
		}
	}
	return out, have
}

// usagePct is the busy share of the ticks between two readings, as a percentage held to 0..100 with one
// decimal. A counter that went backwards (a processor reset, or a reboot between reads) is taken as having
// started again from zero, so it gives the share since then and never a negative or an over-full figure.
func usagePct(prev, cur cpuTicks) (float64, bool) {
	if cur.all < prev.all || cur.busy < prev.busy {
		prev = cpuTicks{}
	}
	dAll := cur.all - prev.all
	if dAll == 0 {
		return 0, false
	}
	p := float64(cur.busy-prev.busy) / float64(dAll) * 100
	if p < 0 {
		p = 0
	}
	if p > 100 {
		p = 100
	}
	return float64(int(p*10+0.5)) / 10, true
}

// cpuUsage keeps the previous sample and the last answer.
type cpuUsage struct {
	mu     sync.Mutex
	at     time.Time
	prev   cpuSample
	havePr bool
	total  float64
	haveT  bool
	cores  []float64
}

// read returns the usage over the span since the last sample taken at least cpuUsageMinInterval ago: the whole
// box (ok false when the counters did not move), and each processor. The first read measures since boot.
func (u *cpuUsage) read(now time.Time, text string) (total float64, haveTotal bool, cores []float64) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.havePr && now.Sub(u.at) >= 0 && now.Sub(u.at) < cpuUsageMinInterval {
		return u.total, u.haveT, append([]float64(nil), u.cores...)
	}
	cur, ok := parseCPUStat(text)
	if !ok {
		return 0, false, nil
	}
	var prev cpuSample // zero: counters count from boot
	if u.havePr {
		prev = u.prev
	}
	u.total, u.haveT = usagePct(prev.total, cur.total)
	u.cores = make([]float64, len(cur.cores))
	for i, c := range cur.cores {
		var p cpuTicks
		if i < len(prev.cores) {
			p = prev.cores[i]
		}
		u.cores[i], _ = usagePct(p, c)
	}
	u.prev, u.havePr, u.at = cur, true, now
	return u.total, u.haveT, append([]float64(nil), u.cores...)
}
