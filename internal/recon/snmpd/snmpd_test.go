package snmpd

import (
	"context"
	"errors"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
)

const ref1, ref2, ref3 = "secret:01J00000000000000000000001", "secret:01J00000000000000000000002", "secret:01J00000000000000000000003"

type row struct {
	path   string
	fields map[string]any
}

func effective(t *testing.T, rows ...row) *schema.Effective {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	for i, r := range rows {
		o := reg.Object(r.path)
		id := schema.SingletonID
		if o.Kind != schema.Singleton {
			id = "01J0000000000000000000010" + string(rune('A'+i))
		}
		rw := schema.NewRow(id, "")
		for k, v := range r.fields {
			if ss, ok := v.([]string); ok {
				as := make([]any, len(ss))
				for i, s := range ss {
					as[i] = s
				}
				v = as
			}
			val, err := o.Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s: %v", r.path, k, err)
			}
			rw = rw.With(k, val)
		}
		b.Put(r.path, rw)
	}
	return &schema.Effective{Registry: reg, Config: b.Done()}
}

func text(t *testing.T, rows ...row) string {
	t.Helper()
	st, err := New(Options{Dir: "/var/lib/flintwall/snmp"}).Desired(effective(t, rows...))
	if err != nil {
		t.Fatal(err)
	}
	return st.(State).Model.Text
}

func has(t *testing.T, text string, lines ...string) {
	t.Helper()
	for _, l := range lines {
		if !strings.Contains("\n"+text, "\n"+l+"\n") {
			t.Errorf("missing %q in\n%s", l, text)
		}
	}
}

func hasNot(t *testing.T, text string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if strings.Contains(text, p) {
			t.Errorf("has %q:\n%s", p, text)
		}
	}
}

var agent = row{"/system/snmp", map[string]any{"disabled": false, "listen-address": []string{"192.0.2.1", "[2001:DB8::1]:1161", "::ffff:198.51.100.1"}}}

var alice = row{"/system/snmp/user", map[string]any{"name": "alice", "authentication-password": ref1, "encryption-password": ref2,
	"allowed-from": []string{"192.0.2.0/24", "2001:db8:5::/48"}}}

// What services.md says snmpd is given, read from it rather than from this code.
func TestSNMPConfig(t *testing.T) {
	got := text(t, agent, alice)
	has(t, got,
		"agentaddress udp:192.0.2.1:161,udp6:[2001:db8::1]:1161,udp:198.51.100.1:161,unix:/var/lib/flintwall/snmp/agent.sock",
		"exactEngineID 0x{{engine-id}}",
		"interface_replace_old yes",
		"sysServices 78",
		"iquerySecName _flintwall",
		"rouser -s usm _flintwall auth",
		"iquerySecLevel authNoPriv",
		`monitor -S -r 10 -e _linkDown "linkDown" ifOperStatus == 2`,
		`monitor -S -r 10 -e _linkUp "linkUp" ifOperStatus != 2`,
		"authtrapenable 1",
		"view _all included .1",
		"view _all excluded .1.3.6.1.2.1.25.4",
		"view _all excluded .1.3.6.1.2.1.25.5",
		"view _all excluded .1.3.6.1.2.1.25.6",
		`createUser alice SHA-256 "{{`+ref1+`}}" AES "{{`+ref2+`}}"`,
		"rouser -s usm alice priv -V _all",
	)
	// No secret is in the model, only its reference.
	hasNot(t, got, "rwuser", "rwcommunity")

	// A v2c community, by source and family, and a view of its own.
	bob := row{"/system/snmp/user", map[string]any{"name": "bob", "version": "v2c", "community": ref3,
		"allowed-from": []string{"192.0.2.7", "2001:db8::/64"}, "view": []string{".1.3.6.1.2.1.2", ".1.3.6.1.2.1.25"}}}
	got = text(t, agent, bob)
	has(t, got,
		`rocommunity "{{`+ref3+`}}" 192.0.2.7/32 -V v_bob`,
		`rocommunity6 "{{`+ref3+`}}" 2001:db8::/64 -V v_bob`,
		"view v_bob included .1.3.6.1.2.1.2",
		"view v_bob included .1.3.6.1.2.1.25",
		"view v_bob excluded .1.3.6.1.2.1.25.4",
	)
	// A view that doesn't reach HOST-RESOURCES-MIB has nothing to exclude, and one that names hrSWRun
	// keeps it.
	carol := row{"/system/snmp/user", map[string]any{"name": "carol", "authentication-password": ref1, "encryption-password": ref2,
		"allowed-from": []string{"192.0.2.0/24"}, "view": []string{".1.3.6.1.2.1.25.4"}}}
	got = text(t, agent, carol)
	has(t, got, "view v_carol included .1.3.6.1.2.1.25.4")
	hasNot(t, got, "view v_carol excluded")

	// Traps: a v3 target over IPv6 with its source, an inform, and the user's keys.
	target := row{"/system/snmp/trap-target", map[string]any{"address": "2001:db8:9::9", "user": "alice", "inform": true, "src-address": "2001:db8::1"}}
	addr := row{"/ipv6/address", map[string]any{"address": "2001:db8::1/64", "interface": "lan"}}
	got = text(t, agent, alice, target, addr)
	has(t, got, `trapsess -v 3 -u alice -l authPriv -a SHA-256 -A "{{`+ref1+`}}" -x AES -X "{{`+ref2+`}}" -Ci -s 2001:db8::1 udp6:[2001:db8:9::9]:162`)
	// No traps asked for: no link traps, and auth failures off.
	quiet := row{"/system/snmp", map[string]any{"disabled": false, "listen-address": []string{"192.0.2.1"}, "traps": []string{}}}
	got = text(t, quiet, alice)
	has(t, got, "authtrapenable 2")
	hasNot(t, got, "monitor ")
	// An interface stands for its addresses.
	byIf := row{"/system/snmp", map[string]any{"disabled": false, "listen-address": []string{"lan"}}}
	got = text(t, byIf, alice, addr, row{"/ip/address", map[string]any{"address": "192.0.2.1/24", "interface": "lan"}})
	if !strings.Contains(got, "udp6:[2001:db8::1]:161") || !strings.Contains(got, "udp:192.0.2.1:161") {
		t.Errorf("an interface's addresses:\n%s", got)
	}
	// A disabled user is left out.
	off := alice
	off.fields = map[string]any{"name": "alice", "authentication-password": ref1, "encryption-password": ref2, "allowed-from": []string{"192.0.2.0/24"}, "disabled": true}
	hasNot(t, text(t, agent, off), "createUser alice")
}

type fakeSecrets map[string]string

func (f fakeSecrets) Get(ref string) ([]byte, error) { return []byte(f[ref]), nil }

func TestRenderPutsSecretsIn(t *testing.T) {
	dir := t.TempDir()
	s := New(Options{Dir: dir, Secrets: fakeSecrets{ref1: "alicepass1", ref2: "alicepriv1"}})
	st, err := s.Desired(effective(t, agent, alice))
	if err != nil {
		t.Fatal(err)
	}
	out, err := s.render(st.(State).Model.Text, "internalpw1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `createUser _flintwall SHA-256 "internalpw1"`) {
		t.Errorf("the internal user's password isn't put in:\n%s", out)
	}
	if !strings.Contains(out, `createUser alice SHA-256 "alicepass1" AES "alicepriv1"`) || strings.Contains(out, "{{") {
		t.Errorf("%s", out)
	}
	// The engine id is made once and kept.
	id1, _ := s.engineID()
	id2, _ := s.engineID()
	if id1 != id2 || !strings.HasPrefix(id1, "80001f8805") || len(id1) != 34 {
		t.Errorf("engine ids %q, %q", id1, id2)
	}
	// Nothing to do when what's there is what's wanted, and a restart when it isn't.
	d := st.(State)
	if ops := s.Plan(d, State{Model: d.Model, Running: true}); len(ops) != 0 {
		t.Errorf("planned %v with nothing changed", ops)
	}
	if ops := s.Plan(d, State{Model: d.Model, Running: false}); len(ops) != 1 || ops[0].Kind != "restart" {
		t.Errorf("not running: %v", ops)
	}
	if ops := s.Plan(State{}, State{Model: d.Model, Running: true}); len(ops) != 1 || ops[0].Kind != "stop" {
		t.Errorf("turned off: %v", ops)
	}
	_ = context.Background()
}

func secretsOf(m map[string]string) fakeSecrets { return fakeSecrets(m) }

func renderOf(t *testing.T, sec fakeSecrets, rows ...row) (string, error) {
	t.Helper()
	s := New(Options{Dir: t.TempDir(), Secrets: sec})
	st, err := s.Desired(effective(t, rows...))
	if err != nil {
		t.Fatal(err)
	}
	return s.render(st.(State).Model.Text, "internalpw1")
}

// The community is quoted in rocommunity, as it is on the trap line, and a value that
// could still split the line is not written at all. Ordinary values come out unchanged.
func TestCommunityIsQuoted(t *testing.T) {
	bob := row{"/system/snmp/user", map[string]any{"name": "bob", "version": "v2c", "community": ref3,
		"allowed-from": []string{"192.0.2.7", "2001:db8::/64"}}}
	target := row{"/system/snmp/trap-target", map[string]any{"address": "192.0.2.9", "user": "bob"}}
	// Positive control: an ordinary community, byte for byte, v4 and v6.
	out, err := renderOf(t, secretsOf(map[string]string{ref3: "public-Comm9"}), agent, bob, target)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range []string{
		`rocommunity "public-Comm9" 192.0.2.7/32 -V _all`,
		`rocommunity6 "public-Comm9" 2001:db8::/64 -V _all`,
		`trapsess -v 2c -c "public-Comm9" udp:192.0.2.9:162`,
	} {
		has(t, out, l)
	}
	// A stored community that would split the line is refused, naming no value.
	for _, bad := range []string{"x 0.0.0.0/0", "ab#cdefgh", `ab\cdefgh`, "ab\"cdefgh", "ab\ncdefgh", "ab\tcdefgh"} {
		out, err := renderOf(t, secretsOf(map[string]string{ref3: bad}), agent, bob)
		if err == nil {
			t.Errorf("%q was written:\n%s", bad, out)
		} else if strings.Contains(err.Error(), bad) {
			t.Errorf("the error shows the secret: %v", err)
		}
	}
}

// Free text is never taken as a placeholder, and a secret's value isn't either.
func TestFreeTextIsNotATemplate(t *testing.T) {
	// Positive control: plain text lands as typed.
	plain := row{"/system/snmp", map[string]any{"disabled": false, "listen-address": []string{"192.0.2.1"},
		"contact": "ops@example.com", "location": "Rack 4, row B"}}
	out, err := renderOf(t, secretsOf(map[string]string{ref1: "alicepass1", ref2: "alicepriv1"}), plain, alice)
	if err != nil {
		t.Fatal(err)
	}
	has(t, out, "sysContact ops@example.com", "sysLocation Rack 4, row B")

	// Each of these would have been replaced by a secret, the engine id or a newline-made line.
	for _, txt := range []string{
		"{{" + ref1 + "}}", "{{internal}}", "{{engine-id}}", "a {{secret:", "{{lit:41}}", "x}} {{internal",
		"# not a comment", `dollar $HOME and "quotes" and back\slash`,
	} {
		r := row{"/system/snmp", map[string]any{"disabled": false, "listen-address": []string{"192.0.2.1"}, "contact": txt, "location": txt}}
		out, err := renderOf(t, secretsOf(map[string]string{ref1: "alicepass1", ref2: "alicepriv1"}), r, alice)
		if err != nil {
			t.Fatalf("%q: %v", txt, err)
		}
		has(t, out, "sysContact "+txt, "sysLocation "+txt)
		if strings.Count(out, "internalpw1") != 2 { // only the two lines the writer made
			t.Errorf("%q changed where the internal password is:\n%s", txt, out)
		}
		if strings.Contains(out, "alicepass1\"\n") && strings.Contains(out, "sysContact alicepass1") {
			t.Errorf("%q leaked a secret", txt)
		}
	}

	// A secret whose value looks like a placeholder is not expanded a second time.
	bob := row{"/system/snmp/user", map[string]any{"name": "bob", "version": "v2c", "community": ref3, "allowed-from": []string{"192.0.2.7"}}}
	out, err = renderOf(t, secretsOf(map[string]string{ref3: "{{internal}}"}), agent, bob)
	if err == nil && strings.Contains(out, "internalpw1\" 192.0.2.7") {
		t.Errorf("a secret was expanded again:\n%s", out)
	}
}

// A-1504: an alarm trap's command line, for a target of each family and each version. The control is the
// same event as a clear, which says so.
func TestAlarmTrapArgv(t *testing.T) {
	ev := AlarmEvent{Kind: "disk-pool:zroot", Severity: "error", Detail: "degraded\nline two", Raised: true}
	v2 := TrapTarget{Args: []string{"-v", "2c", "-c", "public123"}, Host: "udp:192.0.2.9:162"}
	v3 := TrapTarget{V3: true, Args: []string{"-v", "3", "-u", "mon", "-l", "authNoPriv", "-a", "SHA", "-A", "secretsecret"}, Host: "udp6:[2001:db8::9]:162"}
	a := TrapArgv(v2, v2.Args, "80001f88", ev)
	if strings.Join(a[:4], " ") != "-v 2c -c public123" || a[4] != "udp:192.0.2.9:162" || a[5] != "" || a[6] != AlarmOID {
		t.Errorf("v2c: %q", a)
	}
	if contains(a, "-e") {
		t.Errorf("a v2c trap names an engine id: %q", a)
	}
	b := TrapArgv(v3, v3.Args, "80001f88aabb", ev)
	if !contains(b, "-e") || b[indexOf(b, "-e")+1] != "0x80001f88aabb" || !contains(b, "udp6:[2001:db8::9]:162") {
		t.Errorf("v3: %q", b)
	}
	// An inform has the receiver's engine id, not ours.
	inf := v3
	inf.Args = append(append([]string(nil), v3.Args...), "-Ci")
	if c := TrapArgv(inf, inf.Args, "80001f88aabb", ev); contains(c, "-e") {
		t.Errorf("an inform names our engine id: %q", c)
	}
	joined := strings.Join(a, "|")
	if !strings.Contains(joined, "disk-pool:zroot|") || !strings.Contains(joined, "|error|") || !strings.Contains(joined, "degraded line two|") || !strings.HasSuffix(joined, "|s|raised") {
		t.Errorf("the variables: %q", a)
	}
	ev.Raised = false
	if c := TrapArgv(v2, v2.Args, "", ev); c[len(c)-1] != "cleared" {
		t.Errorf("a clear: %q", c)
	}
}

func indexOf(l []string, s string) int {
	for i, x := range l {
		if x == s {
			return i
		}
	}
	return -1
}

func TestSendAlarmTriesEveryTargetAndSaysWhichFailed(t *testing.T) {
	var ran []string
	s := New(Options{Exec: func(_ context.Context, name string, args ...string) ([]byte, error) {
		host := ""
		for _, a := range args {
			if strings.HasPrefix(a, "udp") {
				host = a
			}
		}
		ran = append(ran, host)
		if strings.Contains(host, "192.0.2.9") {
			return []byte("Timeout"), errors.New("exit status 1")
		}
		return nil, nil
	}})
	s.targets = []TrapTarget{{Args: []string{"-v", "2c", "-c", "x"}, Host: "udp:192.0.2.9:162"}, {Args: []string{"-v", "2c", "-c", "x"}, Host: "udp6:[2001:db8::9]:162"}}
	err := s.SendAlarm(context.Background(), AlarmEvent{Kind: "k", Severity: "error", Raised: true})
	if len(ran) != 2 || err == nil || !strings.Contains(err.Error(), "192.0.2.9") || strings.Contains(err.Error(), "2001:db8") {
		t.Errorf("%v %v", ran, err)
	}
	// No targets, no error: alarm in traps with no target is the schema's warning, not a failure here.
	if err := New(Options{}).SendAlarm(context.Background(), AlarmEvent{Kind: "k"}); err != nil {
		t.Error(err)
	}
}

func withAgent(extra map[string]any) row {
	f := map[string]any{}
	for k, v := range agent.fields {
		f[k] = v
	}
	for k, v := range extra {
		f[k] = v
	}
	return row{"/system/snmp", f}
}

// The service-options round: each agent option is written as set, left out at its default, and the
// status programs are the fixed ones.
func TestSNMPServiceOptions(t *testing.T) {
	def := text(t, agent, alice)
	hasNot(t, def, "engineIDType", "sysDescr", "sysObjectID", "interface_fadeout", "maxGetbulk", "extend ", "pass ")
	has(t, def, "exactEngineID 0x{{engine-id}}")
	got := text(t, withAgent(map[string]any{"sys-descr": "Edge box 7", "sys-object-id": ".1.3.6.1.4.1.32473.2.1", "interface-fadeout": 60,
		"max-getbulk-repeats": 5, "max-getbulk-responses": 7}), alice)
	has(t, got, "sysDescr {{lit:"+hexOf("Edge box 7")+"}}", "sysObjectID .1.3.6.1.4.1.32473.2.1", "interface_fadeout 60", "maxGetbulkRepeats 5", "maxGetbulkResponses 7")
	// An id snmpd builds itself: no exact id.
	got = text(t, withAgent(map[string]any{"engine-id-type": "mac", "engine-id-interface": "lan0"}), alice)
	has(t, got, "engineIDType 3", "engineIDNic lan0")
	hasNot(t, text(t, withAgent(map[string]any{"engine-id-type": "mac"}), alice), "engineIDNic")
	hasNot(t, got, "exactEngineID")
	// An id that is set wins, as the type has nothing to build (E-SNMP-12 is the schema's).
	has(t, text(t, withAgent(map[string]any{"engine-id": "80001f8805aabbccddeeff00112233"}), alice), "exactEngineID 0x80001f8805aabbccddeeff00112233")
	// The status programs: only the named ones, each a script the core writes, never a command.
	s := New(Options{Dir: "/var/lib/flintwall/snmp"})
	st, err := s.Desired(effective(t, withAgent(map[string]any{"extend": []string{"conntrack", "pool-health"}, "temperature": true}), alice))
	if err != nil {
		t.Fatal(err)
	}
	m := st.(State).Model
	has(t, m.Text, "extend conntrack /var/lib/flintwall/snmp/extend/conntrack", "extend pool-health /var/lib/flintwall/snmp/extend/pool-health",
		"pass .1.3.6.1.4.1.32473.1.1 /var/lib/flintwall/snmp/extend/temperature")
	hasNot(t, m.Text, "extend version")
	if len(m.Scripts) != 3 || m.Scripts["version"] != "" || !strings.Contains(m.Scripts["conntrack"], "nf_conntrack_count") {
		t.Errorf("scripts: %v", m.Scripts)
	}
	for _, name := range []string{"conntrack", "pool-health", "temperature"} {
		if !strings.HasPrefix(m.Scripts[name], "#!/bin/sh\n") {
			t.Errorf("%s isn't a script: %q", name, m.Scripts[name])
		}
	}
	// A name outside the fixed list never reaches the file: the schema refuses it, and the writer
	// drops it should one be stored anyway.
	if got := ExtendNames([]string{"conntrack", "rm -rf /", "../../bin/sh", "version", "conntrack"}); strings.Join(got, ",") != "conntrack,version" {
		t.Errorf("ExtendNames kept %v", got)
	}
	reg, _ := all.Registry()
	if _, err := reg.Object("/system/snmp").Field("extend").Type.Normalize([]any{"id"}); err == nil {
		t.Error("extend took a program that isn't Flintwall's")
	}
	if _, err := reg.Object("/system/snmp").Field("extend").Type.Normalize([]any{"conntrack"}); err != nil {
		t.Errorf("extend refused a status program: %v", err)
	}
	// A change of a script's text changes the model, so snmpd restarts.
	s2 := New(Options{Dir: "/var/lib/flintwall/snmp", Proc: "/other"})
	st2, _ := s2.Desired(effective(t, withAgent(map[string]any{"extend": []string{"conntrack"}}), alice))
	st1, _ := s.Desired(effective(t, withAgent(map[string]any{"extend": []string{"conntrack"}}), alice))
	if st1.(State).Model.Text == st2.(State).Model.Text {
		t.Error("a changed script leaves the model as it was")
	}
}

func hexOf(s string) string {
	const d = "0123456789abcdef"
	var b strings.Builder
	for _, c := range []byte(s) {
		b.WriteByte(d[c>>4])
		b.WriteByte(d[c&15])
	}
	return b.String()
}
