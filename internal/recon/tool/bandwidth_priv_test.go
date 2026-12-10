package tool

import (
	"context"
	"log/slog"
	"strings"
	"testing"
)

// The bandwidth server and test run iperf3 as an unprivileged account or not at all. With no account
// they refuse (E-BANDWIDTH-1) before anything is started or opened, and a port under 1024, which an
// unprivileged process can't listen on, is refused for the server. Controls: with an account (here
// RunAsSelf, the tests' stand-in) the same arguments get past both checks, and the server's port
// check passes for 5201.
func TestBandwidthToolsNeedAnUnprivilegedAccount(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	none := New(Options{Iperf3: "no-such-iperf3-program", Log: log})
	for name, run := range map[string]func(*Subsystem) error{
		"server": func(s *Subsystem) error {
			_, err := s.bandwidthServer(context.Background(), nil, map[string]any{"port": 5201.0})
			return err
		},
		"test": func(s *Subsystem) error {
			_, err := s.bandwidth(context.Background(), nil, map[string]any{"address": "192.0.2.1"})
			return err
		},
	} {
		err := run(none)
		if err == nil || !strings.Contains(err.Error(), "E-BANDWIDTH-1") {
			t.Errorf("%s with no account: %v, want E-BANDWIDTH-1", name, err)
		}
		own := New(Options{Iperf3: "no-such-iperf3-program", Log: log, RunAsSelf: true})
		err = run(own)
		if err == nil || strings.Contains(err.Error(), "E-BANDWIDTH-1") {
			t.Errorf("%s with an account (control): %v, want to get past the account check", name, err)
		}
	}
	own := New(Options{Iperf3: "no-such-iperf3-program", Log: log, RunAsSelf: true})
	_, err := own.bandwidthServer(context.Background(), nil, map[string]any{"port": 80.0})
	if err == nil || !strings.Contains(err.Error(), "below 1024") {
		t.Errorf("port 80: %v", err)
	}
	_, err = own.bandwidthServer(context.Background(), nil, map[string]any{"port": 1024.0})
	if err == nil || strings.Contains(err.Error(), "below 1024") {
		t.Errorf("port 1024 (control): %v", err)
	}
}
