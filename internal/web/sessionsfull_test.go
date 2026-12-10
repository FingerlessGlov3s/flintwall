package web

import (
	"strings"
	"testing"
)

// A-4353: a full session table is said as full, to a login whose name and password were right, on the page and to
// the interface, over IPv4 and IPv6; a wrong password with the table full reads "Login failed." as every other
// refusal does (the control: a full table is never learnt without the password).
func TestLoginSaysAFullSessionTable(t *testing.T) {
	s, fc := testServer(t, nil)
	h := s.HTTPS()
	fc.full = true
	same := map[string]string{"Sec-Fetch-Site": "same-origin"}
	for _, src := range []string{"192.0.2.10:40000", "[2001:db8::10]:40000"} {
		rec := do(h, "POST", "/login", "fw.example.net", src, same, "name=admin&password=right")
		if rec.Code != 409 || !strings.Contains(rec.Body.String(), "as many web sessions") || cookieOf(rec) != nil {
			t.Errorf("%s: a full table on the page: %d %q", src, rec.Code, rec.Body.String())
		}
		js := map[string]string{"Sec-Fetch-Site": "same-origin", "Content-Type": "application/json", "X-Flintwall-CSRF": "login"}
		rec = do(h, "POST", "/login", "fw.example.net", src, js, `{"name":"admin","password":"right"}`)
		if rec.Code != 409 || !strings.Contains(rec.Body.String(), `"reason":"full"`) {
			t.Errorf("%s: a full table to the interface: %d %s", src, rec.Code, rec.Body.String())
		}
		rec = do(h, "POST", "/login", "fw.example.net", src, js, `{"name":"admin","password":"wrong"}`)
		if rec.Code != 401 || strings.Contains(rec.Body.String(), "sessions") {
			t.Errorf("%s: a wrong password with the table full: %d %s", src, rec.Code, rec.Body.String())
		}
	}
}