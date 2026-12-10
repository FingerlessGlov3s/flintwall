package snmpd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// AlarmOID is the notification an alarm is sent as, with the kind, the severity and the cause as its
// variables and raised or cleared as its last. It is rooted at the documentation
// enterprise number 32473, as every object the box serves is (A-314), beside the temperature object at .1.1
// The variables are .1 kind, .2 severity, .3 cause and .4 raised or cleared, all strings.
const AlarmOID = ".1.3.6.1.4.1.32473.1.2"

// AlarmEvent is what a trap says.
type AlarmEvent struct {
	Kind, Severity, Detail string
	Raised                 bool
}

// TrapArgv is the snmptrap command line for one target and one event. A v3 trap names the agent's engine
// id with -e, which an inform does not (the receiver's is used).
func TrapArgv(t TrapTarget, rendered []string, engine string, ev AlarmEvent) []string {
	argv := append([]string(nil), rendered...)
	if t.V3 && engine != "" && !contains(argv, "-Ci") {
		argv = append(argv, "-e", "0x"+engine)
	}
	state := "cleared"
	if ev.Raised {
		state = "raised"
	}
	// The uptime is left to the tool (empty), then the trap's OID, then the variables.
	return append(argv, t.Host, "", AlarmOID,
		AlarmOID+".1", "s", ev.Kind, AlarmOID+".2", "s", ev.Severity, AlarmOID+".3", "s", oneLine(ev.Detail), AlarmOID+".4", "s", state)
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func oneLine(s string) string {
	s = strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
	if len(s) > 480 {
		s = s[:480]
	}
	return s
}

// secretFlags are the snmptrap options that carry a secret, and the client config directive each
// becomes, so none of them is on a command line where a local user could read it.
var secretFlags = map[string]string{"-c": "defCommunity", "-A": "defAuthPassphrase", "-X": "defPrivPassphrase"}

// splitSecrets takes the secret options out of a target's words and returns the rest, and the lines of
// a net-snmp client config that say the same.
func splitSecrets(args []string) (rest, conf []string) {
	for i := 0; i < len(args); i++ {
		if d, ok := secretFlags[args[i]]; ok && i+1 < len(args) {
			conf = append(conf, d+" "+confQuote(args[i+1]))
			i++
			continue
		}
		rest = append(rest, args[i])
	}
	return rest, conf
}

// confQuote writes a value as one word of a net-snmp config line.
func confQuote(v string) string {
	bs := string(rune(92))
	v = strings.ReplaceAll(strings.ReplaceAll(v, bs, bs+bs), `"`, bs+`"`)
	return `"` + v + `"`
}

// SendAlarm sends a trap for an alarm event to every target. A target that fails is an error beside the
// others, and does not stop them.
func (s *Subsystem) SendAlarm(ctx context.Context, ev AlarmEvent) error {
	s.trapMu.Lock()
	targets, engine := append([]TrapTarget(nil), s.targets...), s.engine
	lazy := !s.resolved && s.wantOn && len(s.want) > 0
	want, exact := append([]TrapTarget(nil), s.want...), s.exact
	s.trapMu.Unlock()
	var errs []error
	if lazy {
		// The core was restarted with snmpd left running, so nothing has applied the targets: resolve
		// them now. A target whose secret can't be read is said, not skipped.
		var err error
		if targets, engine, err = s.resolveTraps(ctx, want, exact); err != nil {
			return fmt.Errorf("alarm traps can't be sent: %w", err)
		}
		s.trapMu.Lock()
		if s.wantOn && !s.resolved && len(s.want) == len(want) {
			s.targets, s.engine, s.resolved = targets, engine, true
		}
		s.trapMu.Unlock()
	}
	for _, t := range targets {
		rest, conf := splitSecrets(t.Args)
		t.Args = rest
		argv := TrapArgv(t, t.Args, engine, ev)
		cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		out, err := s.run(cctx, argv, conf)
		cancel()
		if err != nil {
			errs = append(errs, fmt.Errorf("trap to %s: %s", t.Host, strings.TrimSpace(string(out))+" "+err.Error()))
		}
	}
	return errors.Join(errs...)
}

// noteTraps keeps what the config says the alarm traps are, on every pass, whether or not anything was
// applied: a core restarted while snmpd ran applies nothing, and its traps still go out. SNMP
// off forgets them, so no alarm is sent to the old targets.
func (s *Subsystem) noteTraps(d State) {
	s.trapMu.Lock()
	defer s.trapMu.Unlock()
	if !d.Model.Enabled {
		s.want, s.wantOn, s.targets, s.engine, s.resolved = nil, false, nil, "", false
		return
	}
	s.exact = strings.Contains(d.Model.Text, "exactEngineID")
	if s.wantOn && slices.EqualFunc(s.want, d.Model.AlarmTraps, func(a, b TrapTarget) bool {
		return a.V3 == b.V3 && a.Host == b.Host && slices.Equal(a.Args, b.Args)
	}) {
		return
	}
	s.want, s.wantOn, s.resolved = append([]TrapTarget(nil), d.Model.AlarmTraps...), true, false
}

// resolveTraps puts the secrets into the targets' words, and finds the engine id traps are sent from.
func (s *Subsystem) resolveTraps(ctx context.Context, want []TrapTarget, exact bool) ([]TrapTarget, string, error) {
	var targets []TrapTarget
	for _, t := range want {
		rt := TrapTarget{V3: t.V3, Host: t.Host}
		for _, a := range t.Args {
			r, err := s.render(a, "")
			if err != nil {
				return nil, "", err
			}
			rt.Args = append(rt.Args, strings.Trim(r, `"`))
		}
		targets = append(targets, rt)
	}
	eid, _ := s.engineID()
	if !exact {
		if id, err := s.agentEngineID(ctx); err == nil {
			eid = id
		}
	}
	return targets, eid, nil
}

// run runs snmptrap with its secrets in a client config in a private directory named by
// SNMPCONFPATH, which is gone when the trap has been sent, as agentEngineID's call has its own.
func (s *Subsystem) run(ctx context.Context, argv, conf []string) ([]byte, error) {
	env := append(os.Environ(), "MIBS=", "SNMP_PERSISTENT_DIR="+filepath.Join(s.client(), "persist"))
	if len(conf) > 0 {
		parent := filepath.Join(s.o.Dir, "trap")
		if err := os.MkdirAll(parent, 0o700); err != nil {
			return nil, err
		}
		dir, err := os.MkdirTemp(parent, "t")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(dir)
		if err := os.Chmod(dir, 0o700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(dir, "snmp.conf"), []byte(strings.Join(conf, string(rune(10)))+string(rune(10))), 0o600); err != nil {
			return nil, err
		}
		env = append(env, "SNMPCONFPATH="+dir)
	} else {
		env = append(env, "SNMPCONFPATH="+s.client())
	}
	switch {
	case s.o.ExecEnv != nil:
		return s.o.ExecEnv(ctx, env, s.o.Snmptrap, argv...)
	case s.o.Exec != nil:
		return s.o.Exec(ctx, s.o.Snmptrap, argv...)
	}
	cmd := exec.CommandContext(ctx, s.o.Snmptrap, argv...)
	cmd.Env = env
	return cmd.CombinedOutput()
}
