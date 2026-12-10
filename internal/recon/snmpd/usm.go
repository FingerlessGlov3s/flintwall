package snmpd

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/services"
)

// USMCounters are SNMP-USER-BASED-SM-MIB's usmStats, by name and OID, in the order read (A-456).
var USMCounters = []struct{ Name, OID string }{
	{"unsupported-security-levels", ".1.3.6.1.6.3.15.1.1.1.0"},
	{"not-in-time-windows", ".1.3.6.1.6.3.15.1.1.2.0"},
	{"unknown-user-names", ".1.3.6.1.6.3.15.1.1.3.0"},
	{"unknown-engine-ids", ".1.3.6.1.6.3.15.1.1.4.0"},
	{"wrong-digests", ".1.3.6.1.6.3.15.1.1.5.0"},
	{"decryption-errors", ".1.3.6.1.6.3.15.1.1.6.0"},
	// Not USM's, but where net-snmp 5.9.5.2 counts a request with a wrong privacy key, measured:
	// it decrypts to something that doesn't parse, and decryption-errors stays 0 (A-234).
	{"asn-parse-errors", ".1.3.6.1.2.1.11.6.0"},
}

func (s *Subsystem) client() string { return filepath.Join(s.o.Dir, "client") }
func (s *Subsystem) socket() string { return filepath.Join(s.o.Dir, "agent.sock") }

// writeClient writes net-snmp's client config with the Unix socket's community, so snmpget asks with no
// password on its command line. Readable by root alone, as snmpd's own file is.
func (s *Subsystem) writeClient(internal string) error {
	if err := os.MkdirAll(filepath.Join(s.client(), "persist"), 0o700); err != nil {
		return err
	}
	conf := fmt.Sprintf("defVersion 2c\ndefCommunity %s\npersistentDir %s\n",
		internal, filepath.ToSlash(filepath.Join(s.client(), "persist")))
	return writeFile(filepath.Join(s.client(), "snmp.conf"), []byte(conf), 0o600)
}

// USM reads the counters from snmpd itself, over its Unix socket.
func (s *Subsystem) USM(ctx context.Context) (map[string]int64, error) {
	// v2c, with a community snmpd takes on its Unix socket alone: a v3 read would discover the engine
	// and its time, which snmpd counts in unknown-engine-ids and not-in-time-windows (A-234).
	args := []string{"-Ovq", "-r", "1", "-t", "2", "unix:" + filepath.ToSlash(s.socket())}
	for _, c := range USMCounters {
		args = append(args, c.OID)
	}
	cmd := exec.CommandContext(ctx, s.o.Snmpget, args...)
	cmd.Env = append(os.Environ(), "SNMPCONFPATH="+s.client(), "MIBS=", "SNMP_PERSISTENT_DIR="+filepath.Join(s.client(), "persist"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("snmpget: %v: %s", err, strings.TrimSpace(string(out)))
	}
	lines := strings.Fields(strings.TrimSpace(string(out)))
	if len(lines) != len(USMCounters) {
		return nil, fmt.Errorf("snmpget answered %q", strings.TrimSpace(string(out)))
	}
	m := map[string]int64{}
	for i, c := range USMCounters {
		n, err := strconv.ParseInt(lines[i], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("%s isn't a count: %q", c.Name, lines[i])
		}
		m[c.Name] = n
	}
	return m, nil
}

func total(m map[string]int64) int64 {
	var t int64
	for _, v := range m {
		t += v
	}
	return t
}

// baseline is the counts last acknowledged, for this snmpd: its pid, as the counters start again at
// each start.
func (s *Subsystem) baseline(pid int) map[string]int64 {
	data, _ := os.ReadFile(filepath.Join(s.o.Dir, "usm-acknowledged"))
	f := strings.Fields(string(data))
	m := map[string]int64{}
	if len(f) != 1+len(USMCounters) || f[0] != strconv.Itoa(pid) {
		return m
	}
	for i, c := range USMCounters {
		m[c.Name], _ = strconv.ParseInt(f[i+1], 10, 64)
	}
	return m
}

// usmLines is the counters as status shows them: a line for each, its name and its count, in the order read.
func usmLines(m map[string]int64) []string {
	out := make([]string, 0, len(USMCounters))
	for _, c := range USMCounters {
		out = append(out, fmt.Sprintf("%s %d", c.Name, m[c.Name]))
	}
	return out
}

func (s *Subsystem) acknowledge(pid int, now map[string]int64) error {
	parts := []string{strconv.Itoa(pid)}
	for _, c := range USMCounters {
		parts = append(parts, strconv.FormatInt(now[c.Name], 10))
	}
	return writeFile(filepath.Join(s.o.Dir, "usm-acknowledged"), []byte(strings.Join(parts, " ")+"\n"), 0o600)
}

// usmAlert is the alarm while a counter is above what was last acknowledged.
func (s *Subsystem) usmAlert(ctx context.Context) []recon.Alert {
	pid := s.daemon().PID()
	if pid == 0 {
		return nil
	}
	now, err := s.USM(ctx)
	if err != nil {
		return nil
	}
	base := s.baseline(pid)
	var rose []string
	for _, c := range USMCounters {
		// A v3 client's first request discovers the engine id and its time, which snmpd counts in
		// unknown-engine-ids and not-in-time-windows (RFC 3414 section 4), so they rise with every new
		// poller and alarm on nothing.
		if c.Name == "unknown-engine-ids" || c.Name == "not-in-time-windows" {
			continue
		}
		if d := now[c.Name] - base[c.Name]; d > 0 {
			rose = append(rose, fmt.Sprintf("%s +%d", c.Name, d))
		}
	}
	if len(rose) == 0 {
		return nil
	}
	return []recon.Alert{{Kind: "snmp-usm-errors", Detail: "SNMP requests refused by snmpd since acknowledged: " + strings.Join(rose, ", ") +
		". Their sources are in the firewall's connection log for the SNMP port"}}
}

// ActionPaths implements recon.ActionSource.
func (s *Subsystem) ActionPaths() []string { return []string{services.SNMPPath} }

// Action implements recon.ActionSource: acknowledge-usm-errors takes the counts as they are now.
func (s *Subsystem) Action(ctx context.Context, _, name string, _ *schema.EffRow, _ string, _ map[string]any) (map[string]any, error) {
	if name != "acknowledge-usm-errors" {
		return nil, recon.ErrNoAction
	}
	pid := s.daemon().PID()
	if pid == 0 {
		return nil, recon.Unavailable("E-SNMP-14", "snmpd isn't running")
	}
	now, err := s.USM(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.acknowledge(pid, now); err != nil {
		return nil, err
	}
	out := map[string]any{}
	for k, v := range now {
		out[k] = v
	}
	return out, nil
}
