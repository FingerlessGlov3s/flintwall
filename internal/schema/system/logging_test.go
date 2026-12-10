package system_test

import (
	"testing"

	"flintwall.org/flintwall/internal/schema/system"
)

func codes(t *testing.T, rows ...row) map[string]int {
	t.Helper()
	out := map[string]int{}
	for _, p := range lint(t, rows...) {
		out[p.Code]++
	}
	return out
}

func diskAction(id, name, file string) row {
	return row{system.LoggingActionPath, id, map[string]any{"name": name, "target": "disk", "disk-file-name": file}}
}

// Rotated files are <name>.<n>, so another action's file named so is the same file.
func TestDiskFileNameRotatedCollision(t *testing.T) {
	cases := []struct {
		what string
		a, b string
		want int
	}{
		{"b is a's first rotated file", "events", "events.1", 2},
		{"b is a's tenth rotated file", "events", "events.10", 2},
		{"control: a dot that isn't a number", "events", "events.old", 0},
		{"control: a different stem", "events", "events2.1", 0},
		{"control: a name with digits inside", "events", "ev.1.events", 0},
		{"same name stays refused", "events", "events", 2},
	}
	for _, c := range cases {
		got := codes(t, diskAction("01J00000000000000000000001", "a", c.a), diskAction("01J00000000000000000000002", "b", c.b))["E-LOG-3"]
		if got != c.want {
			t.Errorf("%s: %d E-LOG-3, want %d", c.what, got, c.want)
		}
	}
}

// Tls to a literal address of either family says the certificate has to carry it.
func TestTLSAddressCollectorNotice(t *testing.T) {
	for _, c := range []struct {
		remote string
		want   int
	}{
		{"192.0.2.5", 1},
		{"2001:db8::5", 1},
		{"logs.example.net", 0}, // control: a name
		{"198-51-100-5.example.net", 0},
	} {
		got := codes(t, row{system.LoggingActionPath, "01J00000000000000000000001", map[string]any{
			"name": "c", "target": "remote", "remote": c.remote, "remote-protocol": "tls"}})["N-LOG-1"]
		if got != c.want {
			t.Errorf("remote %s: %d N-LOG-1, want %d", c.remote, got, c.want)
		}
	}
}

// Ca-certificate names a trusted /system/certificate row. Missing, untrusted or disabled
// is refused; a trusted one is accepted. Used with udp, tcp or check-certificate=no it warns.
func TestLoggingActionCACertificate(t *testing.T) {
	const aid, cid = "01J00000000000000000000001", "01J00000000000000000000009"
	act := func(f map[string]any) row {
		m := map[string]any{"name": "c", "target": "remote", "remote": "2001:db8::10", "remote-protocol": "tls", "ca-certificate": cid}
		for k, v := range f {
			m[k] = v
		}
		return row{system.LoggingActionPath, aid, m}
	}
	cert := func(f map[string]any) row {
		m := map[string]any{"name": "ca", "source": "imported", "certificate": system.SamplePEM}
		for k, v := range f {
			m[k] = v
		}
		return row{system.CertPath, cid, m}
	}
	for _, c := range []struct {
		what         string
		rows         []row
		wantE, wantW int
	}{
		{"control: a trusted CA with tls", []row{act(nil), cert(map[string]any{"trusted": true})}, 0, 0},
		{"a row that is not trusted", []row{act(nil), cert(nil)}, 1, 0},
		{"a disabled row", []row{act(nil), cert(map[string]any{"trusted": true, "disabled": true})}, 1, 0},
		{"no such row", []row{act(nil)}, 1, 0},
		{"tcp does not use it", []row{act(map[string]any{"remote-protocol": "tcp"}), cert(map[string]any{"trusted": true})}, 0, 1},
		{"unchecked tls does not use it", []row{act(map[string]any{"check-certificate": false}), cert(map[string]any{"trusted": true})}, 0, 1},
	} {
		got := codes(t, c.rows...)
		if got["E-LOG-6"] != c.wantE || got["W-LOG-8"] != c.wantW {
			t.Errorf("%s: E-LOG-6 %d (want %d), W-LOG-8 %d (want %d)", c.what, got["E-LOG-6"], c.wantE, got["W-LOG-8"], c.wantW)
		}
	}
}
