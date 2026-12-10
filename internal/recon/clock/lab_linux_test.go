//go:build linux

package clock

import (
	"context"
	"encoding/binary"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// The lab's check of the clock-check marker with a real chronyd and a time source that gets the time wrong: the source answers
// right, the first pass of the boot makes the marker and the stamp, then the source answers a year ahead and chronyd
// steps the real clock. The hourly stamp is held, and the marker is taken away with it. Run on a VM of its own with
// chrony installed, as root, FW_LAB_CHRONY=1; the clock is put back at the end by the monotonic time that passed.
func TestLabOnePlainSourceStepsTheClockAHeldStampTakesTheMarkerAway(t *testing.T) {
	if os.Getenv("FW_LAB_CHRONY") != "1" || os.Geteuid() != 0 {
		t.Skip("a real chronyd that steps the real clock: root and FW_LAB_CHRONY=1 on a VM of its own")
	}
	chronyd, err := exec.LookPath("chronyd")
	if err != nil {
		t.Skip("no chronyd")
	}
	for _, fam := range []struct{ name, network, listen, addr string }{
		{"IPv4", "udp4", "127.0.0.1:0", "127.0.0.1"},
		{"IPv6", "udp6", "[::1]:0", "::1"},
	} {
		t.Run(fam.name, func(t *testing.T) {
			startWall, startMono := time.Now(), time.Now()
			t.Cleanup(func() {
				// Put the clock where it would be had nothing stepped it.
				n := startWall.Add(time.Since(startMono))
				tv := syscall.Timeval{Sec: n.Unix(), Usec: int64(n.Nanosecond() / 1000)}
				syscall.Settimeofday(&tv)
			})
			var offset atomic.Int64 // seconds the source is ahead
			conn, err := net.ListenPacket(fam.network, fam.listen)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			go ntpServe(conn, &offset, startWall)
			port := conn.LocalAddr().(*net.UDPAddr).Port
			dir, err := os.MkdirTemp("", "cz") // a short path: a unix socket's is bounded
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.RemoveAll(dir) })
			if err := os.Chmod(dir, 0o750); err != nil { // chronyd refuses a directory of other modes for its socket
				t.Fatal(err)
			}
			sock := filepath.Join(dir, "chronyd.sock")
			cfg := filepath.Join(dir, "chrony.conf")
			conf := "server " + fam.addr + " port " + strconv.Itoa(port) + " iburst minpoll 0 maxpoll 0\n" +
				"makestep 0.1 -1\ncmdport 0\nbindcmdaddress " + sock + "\npidfile " + filepath.Join(dir, "chronyd.pid") + "\n" +
				"noclientlog\nlogdir " + dir + "\nrtcsync\n"
			conf = strings.Replace(conf, "rtcsync\n", "", 1)
			if err := os.WriteFile(cfg, []byte(conf), 0o644); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(chronyd, "-d", "-f", cfg, "-u", "root")
			cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { cmd.Process.Kill(); cmd.Wait() }()
			ctx := context.Background()
			run := func(ctx context.Context, name string, args ...string) ([]byte, error) {
				if name == "chronyc" {
					// chronyc drops to the chrony user, which cannot reach a root-owned directory's socket.
					args = append([]string{"-u", "root"}, args...)
				}
				return exec.CommandContext(ctx, name, args...).CombinedOutput()
			}
			ch := &chrony{} // only for newSub's shape; the subsystem below uses the real chronyc
			s, sdir := newSub(t, ch, &fakeSys{})
			s.o.Exec, s.o.Chronyc, s.o.ChronySock, s.o.Now = run, "chronyc", sock, time.Now
			s.o.Uptime = func() (time.Duration, bool) { return 10 * time.Minute, true }
			s.applied.Parties = 1
			deadline := time.Now().Add(60 * time.Second)
			for {
				if _, synced, local := s.tracking(ctx); synced && !local {
					break
				}
				if time.Now().After(deadline) {
					out, err := run(ctx, "chronyc", "-h", sock, "-c", "tracking")
					src, _ := run(ctx, "chronyc", "-h", sock, "-n", "sources")
					ls, _ := run(ctx, "ls", "-la", dir)
					t.Fatalf("chronyd never synchronised to the right source: tracking %q (%v), sources %q, dir %s", out, err, src, ls)
				}
				time.Sleep(time.Second)
			}
			if err := s.WriteStamp(ctx); err != nil {
				t.Fatal(err)
			}
			if !hasTrusted(sdir) {
				t.Fatal("control: the first good pass made no marker")
			}
			stamp := stampAt(sdir)
			if stamp < time.Now().Add(-time.Minute).Unix() {
				t.Fatalf("control: stamp %d", stamp)
			}
			// The source goes wrong: a year ahead. chronyd steps the real clock.
			offset.Store(365 * 24 * 3600)
			deadline = time.Now().Add(90 * time.Second)
			// By the wall readings alone: the steady reading is what the step does not move.
			for !time.Now().Round(0).After(startWall.Round(0).Add(300 * 24 * time.Hour)) {
				if time.Now().After(deadline) {
					t.Fatal("chronyd never stepped the clock")
				}
				time.Sleep(time.Second)
			}
			if err := s.WriteStamp(ctx); err != nil {
				t.Fatal(err)
			}
			if hasTrusted(sdir) {
				t.Error("the marker is still there for a clock one plain source stepped a year ahead")
			}
			if got := stampAt(sdir); got != stamp {
				t.Errorf("the stamp moved from %d to %d", stamp, got)
			}
			if !s.heldForward {
				t.Error("the subsystem does not say it holds the stamp")
			}
			offset.Store(0)
		})
	}
}

// ntpServe answers client requests with the right time plus the offset, as a source that has it wrong. start carries
// a steady reading.
func ntpServe(conn net.PacketConn, offset *atomic.Int64, start time.Time) {
	buf := make([]byte, 128)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			return
		}
		if n < 48 {
			continue
		}
		// The right time is where the clock was at the start and the steady clock's time since, whatever has stepped the
		// wall clock since, or chronyd would chase its own steps.
		now := start.Add(time.Since(start)).Add(time.Duration(offset.Load()) * time.Second)
		ts := func(t time.Time) uint64 {
			sec := uint64(t.Unix()) + 2208988800
			frac := uint64(t.Nanosecond()) << 32 / 1e9
			return sec<<32 | frac
		}
		resp := make([]byte, 48)
		resp[0] = 0<<6 | 4<<3 | 4 // leap 0, version 4, mode server
		resp[1] = 2               // stratum
		resp[2] = 0               // poll
		resp[3] = 0xEC            // precision
		binary.BigEndian.PutUint32(resp[12:], 0x7F000001)
		binary.BigEndian.PutUint64(resp[16:], ts(now.Add(-time.Second)))
		copy(resp[24:32], buf[40:48]) // origin: the client's transmit time
		binary.BigEndian.PutUint64(resp[32:], ts(now))
		binary.BigEndian.PutUint64(resp[40:], ts(now))
		conn.WriteTo(resp, from)
	}
}
