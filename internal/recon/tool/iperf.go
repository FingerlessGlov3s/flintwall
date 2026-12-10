package tool

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
)

// bandwidth runs /tool/bandwidth-test as an iperf3 client, with --json-stream so the results are
// structured and each second can be shown as it ends (A-520). It works with any iperf3 server,
// /tool/bandwidth-server among them. Stopped, iperf3 is interrupted as Ctrl-C would, and the seconds
// it had are the result.
func (s *Subsystem) bandwidth(ctx context.Context, e *schema.Effective, args map[string]any) (map[string]any, error) {
	if has(args, "src-address") && has(args, "interface") {
		return nil, recon.BadArg("interface", "E-TOOL-1", "src-address and interface together: iperf3 binds an address or a device, so pick one")
	}
	t, err := target(ctx, args)
	if err != nil {
		return nil, err
	}
	duration := dur(args, "duration", 10*time.Second)
	omit := num(args, "omit-seconds", 0)
	udp := str(args, "protocol") == "udp"
	if has(args, "mss") && udp {
		return nil, recon.BadArg("mss", "E-TOOL-2", "mss is for TCP")
	}
	if has(args, "window") && udp {
		return nil, recon.BadArg("window", "E-TOOL-2", "window is for TCP: for UDP, size sets the datagram")
	}
	argv := []string{"--json-stream", "--forceflush", "-c", t.String(), "-p", strconv.Itoa(num(args, "port", 5201)), "-t", strconv.Itoa(int(duration.Round(time.Second) / time.Second)),
		"--connect-timeout", "5000"}
	if t.Is6() {
		argv = append(argv, "-6")
	} else {
		argv = append(argv, "-4")
	}
	if udp {
		argv = append(argv, "-u")
	}
	switch str(args, "direction") {
	case "receive":
		argv = append(argv, "-R")
	case "both":
		argv = append(argv, "--bidir")
	}
	var warnings []string
	if has(args, "local-tx-speed") {
		argv = append(argv, "-b", strconv.Itoa(num(args, "local-tx-speed", 0)))
	}
	rate := num(args, "local-tx-speed", 0)
	if udp && (rate == 0 && has(args, "local-tx-speed") || rate >= 100_000_000) {
		warnings = append(warnings, "a UDP test at this rate loads the network and this box's CPU, and a router's CPU is what it measures")
	}
	warnings = append(warnings, "a test run on this box's own CPU measures this box's limits as well as the path")
	if has(args, "connection-count") {
		argv = append(argv, "-P", strconv.Itoa(num(args, "connection-count", 1)))
	}
	if has(args, "size") {
		argv = append(argv, "-l", strconv.Itoa(num(args, "size", 0)))
	}
	if v := str(args, "src-address"); v != "" {
		a, err := s.source(e, v, t.Is6())
		if err != nil {
			return nil, err
		}
		argv = append(argv, "-B", a.String())
	}
	if v := str(args, "interface"); v != "" {
		argv = append(argv, "--bind-dev", v)
	}
	if has(args, "window") {
		argv = append(argv, "-w", strconv.Itoa(num(args, "window", 0)))
	}
	if has(args, "mss") {
		argv = append(argv, "-M", strconv.Itoa(num(args, "mss", 0)))
	}
	if omit > 0 {
		argv = append(argv, "-O", strconv.Itoa(omit))
	}
	if flag(args, "zero-copy") {
		argv = append(argv, "-Z")
	}
	cred, err := s.bandwidthCred()
	if err != nil {
		return nil, err
	}
	bin, err := look(s.o.Iperf3)
	if err != nil {
		return nil, err
	}
	// The whole run is bounded a little past what it was asked for.
	rctx, cancel := context.WithTimeout(ctx, duration+time.Duration(omit)*time.Second+30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(rctx, bin, argv...)
	interrupt(cmd)
	s.dropPlain(cmd, cred)
	var stderr bytes.Buffer
	st := &iperfStream{ctx: ctx}
	cmd.Stdout, cmd.Stderr = st, &stderr
	runErr := cmd.Run()
	// Stopped, iperf3 says it was interrupted: that's what was asked for, and the seconds it had are
	// the result.
	if stopped(ctx) {
		st.errText = ""
	}
	out, err := parseIperf(st.document())
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" && runErr != nil {
			msg = runErr.Error()
		}
		if ctx.Err() != nil {
			out = map[string]any{"intervals": []map[string]any{}, "status": "stopped"}
			out["command"] = "iperf3 " + shell(argv)
			return out, nil
		}
		return nil, fmt.Errorf("iperf3: %s (%v)", firstNonEmpty(msg, err.Error()), err)
	}
	if ctx.Err() != nil {
		out["status"] = "stopped"
	}
	out["command"] = "iperf3 " + shell(argv)
	if len(warnings) > 0 {
		out["warnings"] = warnings
	}
	return out, nil
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

type iperfSum struct {
	Start       float64 `json:"start"`
	End         float64 `json:"end"`
	Bytes       float64 `json:"bytes"`
	Packets     int     `json:"packets"`
	Bits        float64 `json:"bits_per_second"`
	Retransmits *int    `json:"retransmits"`
	Lost        *int    `json:"lost_packets"`
}

type iperfJSON struct {
	Error     string `json:"error"`
	Intervals []struct {
		Sum      iperfSum `json:"sum"`
		SumBidir iperfSum `json:"sum_bidir_reverse"`
	} `json:"intervals"`
	Start struct {
		TestStart struct {
			Reverse int `json:"reverse"`
			Bidir   int `json:"bidir"`
		} `json:"test_start"`
	} `json:"start"`
	End struct {
		Sum         *iperfSum `json:"sum"`
		SumSent     *iperfSum `json:"sum_sent"`
		SumReceived *iperfSum `json:"sum_received"`
		SentBidir   *iperfSum `json:"sum_sent_bidir_reverse"`
		RecvBidir   *iperfSum `json:"sum_received_bidir_reverse"`
		CPU         struct {
			Host   float64 `json:"host_total"`
			Remote float64 `json:"remote_total"`
		} `json:"cpu_utilization_percent"`
	} `json:"end"`
}

// parseIperf reads iperf3 -J's result into the tool's fields.
func parseIperf(b []byte) (map[string]any, error) {
	var j iperfJSON
	if err := json.Unmarshal(b, &j); err != nil {
		return nil, errors.New("no result")
	}
	if j.Error != "" {
		return nil, errors.New(j.Error)
	}
	out := map[string]any{"status": "done"}
	var ivs []map[string]any
	reverse := j.Start.TestStart.Reverse != 0
	bidir := j.Start.TestStart.Bidir != 0
	var lastTX, lastRX float64
	for _, iv := range j.Intervals {
		row := map[string]any{"start": iv.Sum.Start, "end": iv.Sum.End, "bits-per-second": int64(iv.Sum.Bits)}
		switch {
		case bidir:
			lastTX, lastRX = iv.Sum.Bits, iv.SumBidir.Bits
			row["tx-bits-per-second"], row["rx-bits-per-second"] = int64(lastTX), int64(lastRX)
		case reverse:
			lastRX = iv.Sum.Bits
			row["rx-bits-per-second"] = int64(lastRX)
		default:
			lastTX = iv.Sum.Bits
			row["tx-bits-per-second"] = int64(lastTX)
		}
		if iv.Sum.Retransmits != nil {
			row["retransmits"] = *iv.Sum.Retransmits
		}
		ivs = append(ivs, row)
	}
	out["intervals"] = ivs
	out["tx-current"], out["rx-current"] = int64(lastTX), int64(lastRX)
	var tx, rx float64
	switch {
	case j.End.SumSent != nil: // TCP
		tx = j.End.SumSent.Bits
		if j.End.SumReceived != nil {
			rx = j.End.SumReceived.Bits
		}
		if j.End.SumSent.Retransmits != nil {
			out["retransmits"] = *j.End.SumSent.Retransmits
		}
		if reverse && !bidir {
			tx, rx = 0, j.End.SumReceived.Bits
		}
		if bidir && j.End.RecvBidir != nil {
			rx = j.End.RecvBidir.Bits
		}
	case j.End.Sum != nil: // UDP
		if reverse {
			rx = j.End.Sum.Bits
		} else {
			tx = j.End.Sum.Bits
		}
		if j.End.Sum.Lost != nil {
			out["lost-packets"] = *j.End.Sum.Lost
		}
	}
	for _, s := range []*iperfSum{j.End.SumReceived, j.End.SumSent} {
		if s != nil && s.Lost != nil {
			out["lost-packets"] = *s.Lost
			break
		}
	}
	out["tx-total-average"], out["rx-total-average"] = int64(tx), int64(rx)
	out["local-cpu-load"] = strconv.FormatFloat(j.End.CPU.Host, 'f', 1, 64)
	out["remote-cpu-load"] = strconv.FormatFloat(j.End.CPU.Remote, 'f', 1, 64)
	return out, nil
}
