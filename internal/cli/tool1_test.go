package cli

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/api"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/daemon"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/tool"
	"flintwall.org/flintwall/internal/testbox"
)

// The tools are commands, not tables (A-5500): /tool/ping 192.0.2.1 runs a ping, /tool/ping address=192.0.2.1
// does too, /tool/ping alone is its usage, and a verb that means something on a table (print, set, monitor...)
// is answered with what the menu takes. These tests run the CLI against an engine whose tools are a stand-in
// that records what each run was asked for, so each form is checked by the arguments the core received.

// lookupTool is the stand-in tool with /tool/dns-lookup as well, answering one AAAA record.
type lookupTool struct{ *testbox.Tool }

func (l lookupTool) ActionPaths() []string { return append(l.Tool.ActionPaths(), tool.LookupPath) }
func (l lookupTool) StatusPaths() []string { return l.ActionPaths() }
func (l lookupTool) Action(ctx context.Context, path, name string, row *schema.EffRow, actor string, args map[string]any) (map[string]any, error) {
	if path == tool.PingPath && name == "stop" {
		return map[string]any{"stopped": 0}, nil
	}
	if path != tool.LookupPath {
		return l.Tool.Action(ctx, path, name, row, actor, args)
	}
	if name == "stop" {
		return map[string]any{"stopped": 0}, nil
	}
	if name != "run" {
		return nil, recon.ErrNoAction
	}
	select {
	case l.Calls <- testbox.ToolCall{Path: path, Name: name, Args: args}:
	default:
	}
	recon.Emit(ctx, map[string]any{"text": fmt.Sprintf("%v. 300 IN AAAA 2001:db8::53", args["name"])})
	return map[string]any{"rcode": "NOERROR", "answer": []string{"2001:db8::53"}}, nil
}

func newTool1Session(t *testing.T) *toolSession {
	t.Helper()
	tl := testbox.NewTool()
	b := testbox.NewWith(t, testbox.With{Objects: append(testbox.ToolObjects(), &tool.Lookup), Subsystems: []recon.Subsystem{lookupTool{tl}}})
	srv, err := api.New(b.Engine, func(*http.Request) (commit.Actor, error) { return testbox.Admin("alice"), nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("", "t1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s")
	l, err := daemon.ListenUnix(sock, 0o660)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- api.Serve(ctx, l, srv.Handler()) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	out := &lockedBuffer{}
	intr := make(chan struct{})
	c, err := New(Options{Socket: sock, Stdout: out, Stderr: out, Stdin: strings.NewReader(""), Via: "ssh", Source: "192.0.2.10", Interrupt: intr})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return &toolSession{CLI: c, tool: tl, out: out, intr: intr}
}

func (s *toolSession) reset() {
	s.out.mu.Lock()
	s.out.b.Reset()
	s.out.mu.Unlock()
}

// call is the run the last line asked for, or fails when none was made.
func (s *toolSession) call(t *testing.T) testbox.ToolCall {
	t.Helper()
	select {
	case c := <-s.tool.Calls:
		return c
	case <-time.After(5 * time.Second):
		t.Fatalf("no run was made; the CLI printed:\n%s", s.out.String())
		return testbox.ToolCall{}
	}
}

// noCall fails when a run was made.
func (s *toolSession) noCall(t *testing.T, line string) {
	t.Helper()
	select {
	case c := <-s.tool.Calls:
		t.Errorf("%s: a run was made, of %s with %v", line, c.Path, c.Args)
	case <-time.After(50 * time.Millisecond):
	}
}

// Each form of each tool reaches the core as the same run: the bare word is the first required argument,
// on IPv4, IPv6 and a name, given first or after a keyword, through the tool's path, through run (the name
// scripts and REST use) and through the root shortcuts. Each expectation is the argument read back from what
// the stand-in was asked, so a form that dropped or misplaced the word fails.
func TestToolPathRunsWithPositionalAndKeywordForms(t *testing.T) {
	s := newTool1Session(t)
	for _, c := range []struct {
		line, path, arg, want string
		extra               map[string]string
	}{
		{"/tool/ping 192.0.2.1 count=2", tool.PingPath, "address", "192.0.2.1", map[string]string{"count": "2"}},
		{"/tool/ping address=192.0.2.2 count=2", tool.PingPath, "address", "192.0.2.2", map[string]string{"count": "2"}},
		{"/tool/ping 2001:db8::1 count=1", tool.PingPath, "address", "2001:db8::1", nil},
		{"/tool/ping host1.example.net count=1", tool.PingPath, "address", "host1.example.net", nil},
		{"/tool/ping count=1 interval=1s 198.51.100.3", tool.PingPath, "address", "198.51.100.3", map[string]string{"count": "1"}},
		{"/tool/ping run address=192.0.2.4 count=1", tool.PingPath, "address", "192.0.2.4", nil},
		{"/tool/ping run 2001:db8::4 count=1", tool.PingPath, "address", "2001:db8::4", nil},
		{"/tool ping 192.0.2.5 count=1", tool.PingPath, "address", "192.0.2.5", nil},
		{"/ping 198.51.100.6 count=1", tool.PingPath, "address", "198.51.100.6", nil},
		{"/ping 2001:db8::6 count=1", tool.PingPath, "address", "2001:db8::6", nil},
		{"/ping address=2001:db8::7 count=1", tool.PingPath, "address", "2001:db8::7", nil},
		{"/tool/traceroute 192.0.2.9 queries=1", tool.TraceroutePath, "address", "192.0.2.9", map[string]string{"queries": "1"}},
		{"/tool/traceroute address=2001:db8::9 queries=1", tool.TraceroutePath, "address", "2001:db8::9", nil},
		{"/traceroute 2001:db8::10 protocol=udp queries=1", tool.TraceroutePath, "address", "2001:db8::10", map[string]string{"protocol": "udp"}},
		{"/tool/traceroute run 198.51.100.10 queries=1", tool.TraceroutePath, "address", "198.51.100.10", nil},
		{"/tool/dns-lookup example.com type=AAAA", tool.LookupPath, "name", "example.com", map[string]string{"type": "AAAA"}},
		{"/tool/dns-lookup name=example.net", tool.LookupPath, "name", "example.net", nil},
		{"/dns-lookup 192.0.2.53", tool.LookupPath, "name", "192.0.2.53", nil},
		{"/dns-lookup 2001:db8::53 server=2001:db8::1", tool.LookupPath, "name", "2001:db8::53", map[string]string{"server": "2001:db8::1"}},
		{"/tool/dns-lookup run example.org type=MX", tool.LookupPath, "name", "example.org", map[string]string{"type": "MX"}},
	} {
		s.reset()
		if err := s.Run(c.line); err != nil {
			t.Errorf("%s: %v\n%s", c.line, err, s.out.String())
			continue
		}
		got := s.call(t)
		if got.Path != c.path || got.Name != "run" || fmt.Sprint(got.Args[c.arg]) != c.want {
			t.Errorf("%s: ran %s %s with %s=%v, want %s run with %s", c.line, got.Path, got.Name, c.arg, got.Args[c.arg], c.path, c.want)
		}
		for k, v := range c.extra {
			if fmt.Sprint(got.Args[k]) != v {
				t.Errorf("%s: %s=%v, want %s", c.line, k, got.Args[k], v)
			}
		}
		if _, stray := got.Args["run"]; stray {
			t.Errorf("%s: run reached the core as an argument: %v", c.line, got.Args)
		}
	}
	// The lookup's answer is shown, as for run.
	s.reset()
	if err := s.Run("/dns-lookup example.com type=AAAA"); err != nil || !strings.Contains(s.out.String(), "example.com. 300 IN AAAA 2001:db8::53") {
		t.Errorf("the answer: %v\n%s", err, s.out.String())
	}
	s.call(t)
}

// A line that names the target twice, or gives two bare words, is refused before anything runs. The control is
// the same target named once, which runs.
func TestToolPositionalRefusals(t *testing.T) {
	s := newTool1Session(t)
	for _, line := range []string{
		"/tool/ping 192.0.2.1 address=192.0.2.2",
		"/tool/ping 192.0.2.1 192.0.2.2",
		"/tool/dns-lookup example.com example.net",
		"/ping 2001:db8::1 address=2001:db8::2",
	} {
		code, msg := s.code(line)
		if code != ExitUsage || msg == "" {
			t.Errorf("%s: exit %d %q, want a usage error", line, code, msg)
		}
		s.noCall(t, line)
	}
	if code, msg := s.code("/tool/ping 192.0.2.1 count=1"); code != ExitOK {
		t.Fatalf("control: %d %s", code, msg)
	}
	s.call(t)
}

// code is a line's exit code and error text. A line that starts a run nobody meant (a run with no count is
// continuous for the CLI, which watches) is interrupted and answered as -1, so a broken refusal fails the test
// rather than hanging it. A run is told by the stand-in counting one going, not by the time alone: a line that is
// only slow to answer (an audited action, such as stop, waits on the audit log's write, which takes seconds when
// the whole tree's tests share the disk) is waited for, up to a minute.
func (s *toolSession) code(line string) (int, string) {
	s.reset()
	errc := s.start(line)
	var err error
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	limit := time.After(time.Minute)
	going := 0 // how long a run has been seen going, in ticks
wait:
	for {
		select {
		case err = <-errc:
			break wait
		case <-tick.C:
			if s.tool.Going() == 0 {
				going = 0
				continue
			}
			if going++; going < 30 {
				continue
			}
		case <-limit:
		}
		select {
		case s.intr <- struct{}{}:
		case <-time.After(time.Second):
		}
		select {
		case <-errc:
		case <-time.After(5 * time.Second):
		}
		return -1, "ran until interrupted: " + line
	}
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	return CodeOf(err), msg
}

// The path alone is its usage: the line it takes and its arguments, never a table, a run or an error line. A
// script gets exit 2 and the usage on its error output; a terminal is told and the line succeeds.
func TestToolBarePathIsUsage(t *testing.T) {
	s := newTool1Session(t)
	for _, c := range []struct{ line, usage, arg string }{
		{"/tool/ping", "usage: /tool/ping <address> [count= interval= size= ...]", "do-not-fragment="},
		{"/ping", "usage: /tool/ping <address>", "count="},
		{"/tool/traceroute", "usage: /tool/traceroute <address> [protocol= port= max-hops= ...]", "repeat="},
		{"/traceroute", "usage: /tool/traceroute <address>", "queries="},
		{"/tool/dns-lookup", "usage: /tool/dns-lookup <name> [type= class= server= ...]", "server="},
		{"/dns-lookup", "usage: /tool/dns-lookup <name>", "type="},
	} {
		code, msg := s.code(c.line)
		out := s.out.String()
		if code != ExitUsage || msg != "" {
			t.Errorf("%s: exit %d %q, want 2 with nothing more", c.line, code, msg)
		}
		if !strings.Contains(out, c.usage) || !strings.Contains(out, "\n  "+c.arg) || !strings.Contains(out, "arguments:") {
			t.Errorf("%s: the usage is missing %q or %q:\n%s", c.line, c.usage, c.arg, out)
		}
		for _, verb := range []string{"print", "monitor", "set", "get", "unset", "export"} {
			if regexp.MustCompile(`(^|\s)` + verb + `(\s|$)`).MatchString(out) {
				t.Errorf("%s: the usage offers %q:\n%s", c.line, verb, out)
			}
		}
		s.noCall(t, c.line)
	}
	// The other commands of a tool are listed, the one its path runs is not.
	s.code("/tool/ping")
	if out := s.out.String(); !strings.Contains(out, "commands:\n  stop") || strings.Contains(out, "\n  run ") {
		t.Errorf("ping's commands:\n%s", out)
	}
	// On a terminal it is help: the line succeeds.
	term, _ := fakeTerminal("")
	s.o.Term = term
	defer func() { s.o.Term = nil }()
	if code, msg := s.code("/tool/ping"); code != ExitOK || !strings.Contains(s.out.String(), "usage: /tool/ping <address>") {
		t.Errorf("on a terminal: %d %q\n%s", code, msg, s.out.String())
	}
	if s.cwd == "/tool/ping" {
		t.Error("the bare path went into the menu instead of saying its usage")
	}
}

// A verb that means something on a table is answered, on one line, with what the tool takes, and nothing runs;
// on a terminal too, where an abbreviation could otherwise have chosen one. The controls are the tool's own
// stop, which is a command there, and run, which still runs.
func TestToolVerbsAreRefusedWithWhatTheMenuTakes(t *testing.T) {
	s := newTool1Session(t)
	verbs := []string{"print", "get", "set", "unset", "add", "remove", "enable", "disable", "comment", "move", "copy", "monitor", "export", "status", "action", "edit"}
	for _, term := range []bool{false, true} {
		if term {
			tm, _ := fakeTerminal("")
			s.o.Term = tm
		}
		for _, v := range verbs {
			for _, c := range []struct{ path, want string }{
				{"/tool/ping", "/tool/ping takes an address: /tool/ping <address> [count= interval= size= ...]; for one named " + v + ", give address=" + v},
				{"/tool/traceroute", "/tool/traceroute takes an address: /tool/traceroute <address>"},
				{"/tool/dns-lookup", "/tool/dns-lookup takes a name: /tool/dns-lookup <name>"},
			} {
				line := c.path + " " + v
				code, msg := s.code(line)
				if code != ExitUsage || !strings.HasPrefix(msg, c.want) || strings.Contains(msg, "\n") {
					t.Errorf("terminal %v, %s: exit %d %q, want one line starting %q", term, line, code, msg, c.want)
				}
				s.noCall(t, line)
			}
		}
	}
	s.o.Term = nil
	if code, msg := s.code("/tool/ping stop"); code != ExitOK {
		t.Errorf("stop: %d %s", code, msg)
	}
	if code, msg := s.code("/tool/ping run 192.0.2.1 count=1"); code != ExitOK {
		t.Errorf("run: %d %s", code, msg)
	}
	s.call(t)
}

// Completion and help at a tool offer its arguments and its own commands, never a verb, and never run by name;
// the controls are the arguments and stop being offered, and a value list completing.
func TestToolCompletionAndHelpOfferOnlyWhatWorks(t *testing.T) {
	s := newTool1Session(t)
	term, _ := fakeTerminal("")
	s.o.Term = term
	defer func() { s.o.Term = nil }()
	verbs := []string{"print", "get", "set", "unset", "monitor", "add", "remove", "enable", "disable", "comment", "export", "status", "action", "run"}
	for _, c := range []struct {
		line string
		want []string
	}{
		{"/tool/ping ", []string{"address=", "count=", "interface=", "stop"}},
		{"/tool/ping 192.0.2.1 ", []string{"count=", "do-not-fragment="}},
		{"/tool/ping 2001:db8::1 ", []string{"ipv6=", "src-address="}},
		{"/tool/traceroute ", []string{"address=", "protocol=", "stop"}},
		{"/tool/dns-lookup ", []string{"name=", "type=", "server="}},
		{"/tool/dns-lookup example.com ", []string{"type=", "protocol="}},
		{"/ping ", []string{"address=", "count=", "stop"}},
		{"/ping 2001:db8::1 ", []string{"count=", "ipv6="}},
		{"/dns-lookup example.com ", []string{"type=", "server="}},
	} {
		_, got := s.Complete(c.line)
		for _, w := range c.want {
			if !slices.Contains(got, w) {
				t.Errorf("%q: %s not offered: %v", c.line, w, got)
			}
		}
		for _, v := range verbs {
			if slices.Contains(got, v) {
				t.Errorf("%q: offers %s: %v", c.line, v, got)
			}
		}
	}
	if _, got := s.Complete("/tool/traceroute 192.0.2.1 protocol="); !slices.Equal(got, []string{"protocol=icmp", "protocol=tcp", "protocol=udp"}) {
		t.Errorf("a value: %v", got)
	}
	if _, got := s.Complete("/tool/ping pr"); len(got) != 0 {
		t.Errorf("a verb's start completes to %v", got)
	}
	if got := s.commandsAt(s.s.Find("/tool/ping")); !slices.Equal(got, []string{"stop"}) {
		t.Errorf("ping's commands: %v", got)
	}
	if got := s.commandsAt(s.s.Find("/tool/dns-lookup")); len(got) != 0 {
		t.Errorf("dns-lookup's commands: %v", got)
	}
	for _, line := range []string{"/tool/ping ?", "/ping ?", "/tool/ping 192.0.2.1 ?", "help /tool/ping"} {
		s.reset()
		if err := s.Run(line); err != nil {
			t.Errorf("%s: %v", line, err)
		}
		out := s.out.String()
		if !strings.Contains(out, "usage: /tool/ping <address>") || regexp.MustCompile(`\s(print|monitor|set|get)\s`).MatchString(out) {
			t.Errorf("%s:\n%s", line, out)
		}
	}
	s.reset()
	if err := s.Run("/tool/ping address= ?"); err != nil || !strings.Contains(s.out.String(), "given first, it needs no address=") {
		t.Errorf("an argument's help: %v\n%s", err, s.out.String())
	}
	s.reset()
	if err := s.Run("/dns-lookup ?"); err != nil || !strings.Contains(s.out.String(), "usage: /tool/dns-lookup <name>") {
		t.Errorf("/dns-lookup ?: %v\n%s", err, s.out.String())
	}
	if !slices.Contains(s.commandsAt(s.s.Root), "dns-lookup") {
		t.Error("/dns-lookup is not a root command")
	}
}

// The generic rule, from the schema alone: a menu that is a command offers no verb; one with no settings offers
// nothing that sets; one with nothing to show offers nothing that prints. The controls are a menu with settings
// and one with status, which keep theirs.
func TestVerbsFollowWhatTheMenuHas(t *testing.T) {
	c := &CLI{}
	act := []Action{{Name: "reboot", Impact: "disrupts", Scope: "object"}}
	for _, x := range []struct {
		name string
		o    *Object
		yes  []string
		no   []string
	}{
		{"command", &Object{Kind: "singleton", Runs: "run", Status: []StatusField{{Name: "sent"}}, Actions: []Action{{Name: "run", Scope: "object"}}},
			nil, []string{"print", "get", "set", "unset", "monitor", "status", "export", "action", "enable"}},
		{"actions alone", &Object{Kind: "singleton", Actions: act},
			[]string{"action"}, []string{"print", "get", "set", "unset", "monitor", "status", "export"}},
		{"status alone", &Object{Kind: "singleton", Status: []StatusField{{Name: "uptime"}}},
			[]string{"print", "get", "monitor", "status"}, []string{"set", "unset", "export", "action"}},
		{"settings", &Object{Kind: "singleton", Fields: []Field{{Name: "mtu"}}},
			[]string{"print", "get", "set", "unset", "export"}, []string{"add", "remove", "action"}},
		{"collection", &Object{Kind: "collection", Fields: []Field{{Name: "name"}, {Name: "disabled"}, {Name: "comment"}}, Actions: act},
			[]string{"print", "set", "add", "remove", "enable", "comment", "export", "action"}, []string{"move"}},
	} {
		for _, v := range x.yes {
			if !c.allowed(x.o, v) {
				t.Errorf("%s: %s is hidden", x.name, v)
			}
		}
		for _, v := range x.no {
			if c.allowed(x.o, v) {
				t.Errorf("%s: %s is offered", x.name, v)
			}
		}
	}
}

// The control for code's watchdog: a line that does start a run nobody stops is still interrupted and answered as
// -1, now that a slow answer is waited for and only a run seen going is cut short.
func TestToolLineThatRunsIsCaughtByTheWatchdog(t *testing.T) {
	s := newTool1Session(t)
	for _, line := range []string{"/tool/ping 192.0.2.1", "/tool/ping 2001:db8::1"} {
		if code, msg := s.code(line); code != -1 {
			t.Errorf("%s: a continuous run was answered %d %q, not caught", line, code, msg)
		}
	}
}
