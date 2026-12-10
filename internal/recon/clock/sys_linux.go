//go:build linux

package clock

import (
	"os"
	"time"

	"golang.org/x/sys/unix"
)

type realSys struct{ rtcDev string }

func (realSys) Adjtimex() (Adj, error) {
	var t unix.Timex
	if _, err := unix.Adjtimex(&t); err != nil {
		return Adj{}, err
	}
	// maxerror and esterror are microseconds.
	return Adj{Unsynced: t.Status&unix.STA_UNSYNC != 0, MaxError: time.Duration(t.Maxerror) * time.Microsecond,
		EstError: time.Duration(t.Esterror) * time.Microsecond, TAI: int(t.Tai)}, nil
}

func (realSys) SetTime(t time.Time) error {
	ts := unix.NsecToTimespec(t.UnixNano())
	return unix.ClockSettime(unix.CLOCK_REALTIME, &ts)
}

func (r realSys) RTCSet(t time.Time) error {
	f, err := os.OpenFile(r.rtcDev, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	t = t.UTC()
	return unix.IoctlSetRTCTime(int(f.Fd()), &unix.RTCTime{Sec: int32(t.Second()), Min: int32(t.Minute()), Hour: int32(t.Hour()),
		Mday: int32(t.Day()), Mon: int32(t.Month()) - 1, Year: int32(t.Year() - 1900)})
}
