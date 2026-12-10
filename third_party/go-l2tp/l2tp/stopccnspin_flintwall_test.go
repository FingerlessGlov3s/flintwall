package l2tp

// Flintwall patch 15's test: the wait after a StopCCN does not spin when the receiver has ended. Run as for
// patch 11.

import (
	"syscall"
	"testing"
	"time"

	"github.com/go-kit/kit/log"
)

func userCPU() float64 {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0
	}
	return float64(ru.Utime.Sec) + float64(ru.Utime.Usec)/1e6 + float64(ru.Stime.Sec) + float64(ru.Stime.Usec)/1e6
}

func TestStopCCNWaitDoesNotSpinOnAClosedReceiver(t *testing.T) {
	const wait = 400 * time.Millisecond
	run := func(closed bool) (cpu float64, took time.Duration) {
		ch := make(chan *recvMsg)
		if closed {
			close(ch)
		}
		dt := &dynamicTunnel{baseTunnel: &baseTunnel{logger: log.NewNopLogger(), cfg: &TunnelConfig{StopCCNTimeout: wait}}, isClosing: true}
		dt.xport = &transport{recvChan: ch}
		before, start := userCPU(), time.Now()
		dt.fsmActOnStopccn(nil)
		return userCPU() - before, time.Since(start)
	}
	// The control: a receiver that is still there waits out the timer and uses no CPU.
	if cpu, took := run(false); took < wait || cpu > 0.1 {
		t.Fatalf("control: took %v, cpu %.3fs", took, cpu)
	}
	cpu, took := run(true)
	if took < wait {
		t.Errorf("a closed receiver ended the wait at %v, before the timer", took)
	}
	if cpu > 0.1 {
		t.Errorf("the wait with a closed receiver used %.3fs of CPU in %v", cpu, took)
	}
}
